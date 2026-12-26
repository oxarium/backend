//! The alerts API (OB-02): alerts, the workspace's rule switches and
//! thresholds, and its channels.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::alerts::address::{self, Address};
use crate::alerts::message::{Fact, Kind, Message, Workspace};
use crate::alerts::send::{WAY, Way};
use crate::alerts::{self, RULES, Setting, links, queue, send};
use crate::crypto::{Aad, Sealed};
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::{Action, workspace_access};
use crate::principal::{Caller, Principal};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

/// Channels a workspace may have.
pub const MAX_CHANNELS: i64 = 10;
const MAX_ADDRESSES: usize = 10;

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

// ------------------------------------------------------------------ alerts

#[derive(sqlx::FromRow)]
struct AlertRow {
    id: Uuid,
    workspace_id: Uuid,
    rule: String,
    status: String,
    target_type: String,
    target_id: String,
    target_name: String,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    summary: String,
    details: Value,
    started_at: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
}

const ALERT_COLUMNS: &str = "id, workspace_id, rule, status, target_type, target_id, target_name, project_id, \
                             environment_id, summary, details, started_at, resolved_at";

fn alert_view(a: AlertRow) -> Value {
    json!({
        "id": a.id,
        "workspace_id": a.workspace_id,
        "rule": a.rule,
        "status": a.status,
        "target": {
            "type": a.target_type, "id": a.target_id, "name": a.target_name,
            "project_id": a.project_id, "environment_id": a.environment_id,
        },
        "summary": a.summary,
        "details": a.details,
        "started_at": rfc3339(a.started_at),
        "resolved_at": a.resolved_at.map(rfc3339),
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct AlertsQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub status: Option<String>,
    pub project_id: Option<String>,
}

/// Firing first, then newest.
pub async fn list(state: &AppState, caller: &Caller, workspace_id: Uuid, q: AlertsQuery) -> AppResult<Page<Value>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertRead)?;
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let status = q.status.filter(|s| !s.is_empty());
    if status.as_deref().is_some_and(|s| !matches!(s, "firing" | "resolved")) {
        v.error("status", "invalid_format");
    }
    let project_id = match q.project_id.as_deref().filter(|p| !p.is_empty()) {
        None => None,
        Some(raw) => {
            let id = Uuid::try_parse(raw).ok();
            if id.is_none() {
                v.error("project_id", "invalid_format");
            }
            id
        }
    };
    v.finish()?;
    let rows: Vec<AlertRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ALERT_COLUMNS} FROM alerts a \
          WHERE workspace_id = $1 AND ($2::text IS NULL OR status = $2) AND ($3::uuid IS NULL OR project_id = $3) \
            AND ($4::uuid IS NULL OR ((status = 'firing'), id) < \
                 (SELECT (c.status = 'firing'), c.id FROM alerts c WHERE c.id = $4 AND c.workspace_id = $1)) \
          ORDER BY (status = 'firing') DESC, id DESC LIMIT $5"
    )))
    .bind(workspace_id)
    .bind(status)
    .bind(project_id)
    .bind(page.before)
    .bind(page.fetch_limit())
    .fetch_all(&state.db)
    .await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let page = Page::from_rows(ids, page, |id| *id);
    let data = rows.into_iter().take(page.data.len()).map(alert_view).collect();
    Ok(Page { data, next_cursor: page.next_cursor })
}

/// Closes an alert only a person can close (`ledger_integrity_failed`).
pub async fn acknowledge(state: &AppState, caller: &Caller, workspace_id: Uuid, alert_id: Uuid) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertAdmin)?;
    let mut tx = state.db.begin().await?;
    let row: Option<AlertRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ALERT_COLUMNS} FROM alerts WHERE id = $1 AND workspace_id = $2 FOR UPDATE"
    )))
    .bind(alert_id)
    .bind(workspace_id)
    .fetch_optional(&mut *tx)
    .await?;
    let row = row.ok_or_else(AppError::not_found)?;
    let manual = alerts::rule(&row.rule).is_some_and(|r| r.locked);
    if !manual || row.status != "firing" {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "Only a firing alert that no check can close (ledger_integrity_failed) is acknowledged.",
        ));
    }
    let row: AlertRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE alerts SET status = 'resolved', resolved_at = now(), \
                details = details || jsonb_build_object('acknowledged_by', $2::text) \
          WHERE id = $1 RETURNING {ALERT_COLUMNS}"
    )))
    .bind(alert_id)
    .bind(caller.principal.actor().name)
    .fetch_one(&mut *tx)
    .await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "alert.acknowledged")
            .resource(Resource::new("alert", alert_id, &row.target_name))
            .meta(json!({ "rule": row.rule, "project_id": row.project_id })),
    )
    .await?;
    let closed = alerts::Change { alert_id, fired: false, to: alerts::Audience::Everyone };
    alerts::tell(&mut tx, &state.config, &[closed], Vec::new()).await?;
    tx.commit().await?;
    state.alerts.kick();
    Ok(alert_view(row))
}

// ------------------------------------------------------------------ rules

async fn stored_settings(state: &AppState, workspace_id: Uuid) -> AppResult<Vec<(String, bool, Value)>> {
    Ok(sqlx::query_as("SELECT rule, enabled, thresholds FROM alert_rule_settings WHERE workspace_id = $1")
        .bind(workspace_id)
        .fetch_all(&state.db)
        .await?)
}

/// The rules a workspace sees: those that apply here, and `server_disk_low` only where somebody who
/// runs the installation is an owner.
async fn rules_view(state: &AppState, workspace_id: Uuid) -> AppResult<Vec<Value>> {
    let stored = stored_settings(state, workspace_id).await?;
    let runs_it: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM memberships m JOIN operators o ON o.account_id = m.account_id \
                         WHERE m.workspace_id = $1 AND m.role::text = 'owner')",
    )
    .bind(workspace_id)
    .fetch_one(&state.db)
    .await?;
    let shown = RULES.iter().filter(|r| r.applies(&state.config) && (runs_it || r.name != "server_disk_low"));
    Ok(shown
        .map(|rule| {
            let s = stored.iter().find(|(name, _, _)| name == rule.name).map(|(_, e, t)| (*e, t.clone()));
            let setting = Setting::of(rule, s);
            json!({ "rule": rule.name, "enabled": setting.enabled, "locked": rule.locked,
                    "thresholds": setting.thresholds })
        })
        .collect())
}

pub async fn rules(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<Value>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertRead)?;
    rules_view(state, workspace_id).await
}

#[derive(Debug, Deserialize)]
pub struct RulesUpdate {
    pub data: Option<Vec<RuleUpdate>>,
}

#[derive(Debug, Deserialize)]
pub struct RuleUpdate {
    pub rule: Option<String>,
    pub enabled: Option<bool>,
    pub thresholds: Option<Map<String, Value>>,
}

pub async fn put_rules(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: RulesUpdate,
) -> AppResult<Vec<Value>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertAdmin)?;
    let mut errors = Vec::new();
    let Some(items) = req.data else { return Err(AppError::field("data", "required")) };
    let stored = stored_settings(state, workspace_id).await?;
    let mut changes: Vec<(&'static str, bool, Map<String, Value>)> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let Some(rule) = item.rule.as_deref().and_then(alerts::rule) else {
            errors.push(FieldError::new(format!("data[{i}].rule"), "invalid_format"));
            continue;
        };
        if changes.iter().any(|(name, _, _)| *name == rule.name) {
            errors.push(FieldError::new(format!("data[{i}].rule"), "duplicate"));
            continue;
        }
        if rule.locked && item.enabled == Some(false) {
            errors.push(FieldError::new(format!("data[{i}].enabled"), "locked"));
        }
        let current =
            Setting::of(rule, stored.iter().find(|(n, _, _)| n == rule.name).map(|(_, e, t)| (*e, t.clone())));
        let mut thresholds = current.thresholds;
        for (name, value) in item.thresholds.iter().flatten() {
            let field = format!("data[{i}].thresholds.{name}");
            let Some(&(_, _, low, high)) = rule.thresholds.iter().find(|(n, ..)| n == name) else {
                errors.push(FieldError::new(field, "unknown"));
                continue;
            };
            match value.as_f64() {
                Some(n) if (low..=high).contains(&n) => {
                    thresholds.insert(name.clone(), json!(n));
                }
                Some(_) => errors.push(FieldError::new(field, "out_of_range")),
                None => errors.push(FieldError::new(field, "invalid_format")),
            }
        }
        changes.push((rule.name, item.enabled.unwrap_or(current.enabled), thresholds));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let mut tx = state.db.begin().await?;
    for (rule, enabled, thresholds) in &changes {
        sqlx::query(
            "INSERT INTO alert_rule_settings (workspace_id, rule, enabled, thresholds) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (workspace_id, rule) DO UPDATE SET enabled = EXCLUDED.enabled, thresholds = EXCLUDED.thresholds",
        )
        .bind(workspace_id)
        .bind(rule)
        .bind(enabled)
        .bind(Value::Object(thresholds.clone()))
        .execute(&mut *tx)
        .await?;
    }
    let audit = AuditCtx::from_caller(caller);
    let meta: Vec<Value> = changes
        .iter()
        .map(|(rule, enabled, thresholds)| json!({ "rule": rule, "enabled": enabled, "thresholds": thresholds }))
        .collect();
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "alert_rules.updated")
            .resource(Resource::new("workspace", workspace_id, ""))
            .meta(json!({ "rules": meta })),
    )
    .await?;
    tx.commit().await?;
    alerts::poke();
    rules_view(state, workspace_id).await
}

// ------------------------------------------------------------------ channels

#[derive(sqlx::FromRow)]
struct ChannelRow {
    id: Uuid,
    workspace_id: Uuid,
    #[sqlx(rename = "type")]
    kind: String,
    name: String,
    status: String,
    enabled: bool,
    addresses: Option<Vec<String>>,
    chat_title: Option<String>,
    link_code: Option<String>,
    link_expires_at: Option<OffsetDateTime>,
    url_hint: Option<String>,
    deployments: bool,
    approvals: bool,
    last_error: Option<Value>,
    rules: Option<Vec<String>>,
    project_ids: Option<Vec<Uuid>>,
    created_at: OffsetDateTime,
}

const CHANNEL_COLUMNS: &str = "id, workspace_id, type, name, status, enabled, addresses, chat_title, link_code, \
                               link_expires_at, url_hint, deployments, approvals, last_error, rules, project_ids, \
                               created_at";

fn channel_view(state: &AppState, c: &ChannelRow) -> Value {
    let pending_link = c.link_expires_at.filter(|at| *at > OffsetDateTime::now_utc()).and(c.link_code.as_deref());
    let link_url = match (pending_link, state.config.telegram.as_ref()) {
        (Some(code), Some(cfg)) => Some(format!("https://t.me/{}?start={code}", cfg.username)),
        _ => None,
    };
    json!({
        "id": c.id,
        "workspace_id": c.workspace_id,
        "type": c.kind,
        "name": c.name,
        "status": c.status,
        "enabled": c.enabled,
        "addresses": c.addresses,
        "chat_title": c.chat_title,
        "link_url": link_url,
        "link_expires_at": link_url.as_ref().and(c.link_expires_at).map(rfc3339),
        "url_hint": c.url_hint,
        "deployments": c.deployments,
        "approvals": c.approvals,
        "last_error": c.last_error,
        "rules": c.rules,
        "project_ids": c.project_ids,
        "created_at": rfc3339(c.created_at),
    })
}

pub async fn channels(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertAdmin)?;
    let rows: Vec<ChannelRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {CHANNEL_COLUMNS} FROM alert_channels WHERE workspace_id = $1 ORDER BY id"
    )))
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?;
    let data: Vec<Value> = rows.iter().map(|c| channel_view(state, c)).collect();
    Ok(json!({ "data": data, "telegram_available": state.config.telegram.is_some() }))
}

/// `rules` and `project_ids` of a request: absent, null (= every), or a list.
type Filters = (Option<Option<Vec<String>>>, Option<Option<Vec<Uuid>>>);

fn filters(v: &mut Validator, rules: Option<&Value>, projects: Option<&Value>) -> Filters {
    let rules = rules.map(|value| match value {
        Value::Null => None,
        Value::Array(items) => {
            let mut rules = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match item.as_str().and_then(alerts::rule) {
                    Some(rule) if !rules.contains(&rule.name.to_owned()) => rules.push(rule.name.to_owned()),
                    Some(_) => {}
                    None => v.error(&format!("rules[{i}]"), "invalid_format"),
                }
            }
            Some(rules)
        }
        _ => {
            v.error("rules", "invalid_format");
            None
        }
    });
    let projects = projects.map(|value| match value {
        Value::Null => None,
        Value::Array(items) => {
            let mut ids = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match item.as_str().and_then(|s| Uuid::try_parse(s).ok()) {
                    Some(id) if !ids.contains(&id) => ids.push(id),
                    Some(_) => {}
                    None => v.error(&format!("project_ids[{i}]"), "invalid_format"),
                }
            }
            Some(ids)
        }
        _ => {
            v.error("project_ids", "invalid_format");
            None
        }
    });
    (rules, projects)
}

async fn check_projects(state: &AppState, workspace_id: Uuid, ids: Option<&Vec<Uuid>>) -> AppResult<()> {
    let Some(ids) = ids.filter(|ids| !ids.is_empty()) else { return Ok(()) };
    let found: i64 = sqlx::query_scalar("SELECT count(*) FROM projects WHERE workspace_id = $1 AND id = ANY($2)")
        .bind(workspace_id)
        .bind(ids)
        .fetch_one(&state.db)
        .await?;
    if usize::try_from(found).unwrap_or(0) != ids.len() {
        return Err(AppError::field("project_ids", "not_found"));
    }
    Ok(())
}

fn channel_name(v: &mut Validator, raw: Option<&Value>, default: &str) -> String {
    match raw {
        None | Some(Value::Null) => default.to_owned(),
        Some(Value::String(s)) => v.name("name", Some(s), 60),
        Some(_) => {
            v.error("name", "invalid_format");
            String::new()
        }
    }
}

/// What a channel is called when nobody names it.
fn default_name(kind: &str) -> &'static str {
    match kind {
        "telegram" => "Telegram",
        "discord" => "Discord",
        "slack" => "Slack",
        "webhook" => "Webhook",
        _ => "Email",
    }
}

/// `deployments` and `approvals` of a request; `None`: not said.
fn flag(v: &mut Validator, field: &str, raw: Option<&Value>) -> Option<bool> {
    match raw {
        None | Some(Value::Null) => None,
        Some(Value::Bool(on)) => Some(*on),
        Some(_) => {
            v.error(field, "invalid_format");
            None
        }
    }
}

/// The address a request gives to a `kind` of channel.
async fn channel_address(state: &AppState, v: &mut Validator, kind: &str, raw: Option<&Value>) -> Option<Address> {
    let has_one = address::TYPES.contains(&kind);
    let checked = match raw {
        None | Some(Value::Null) if has_one => Err("required"),
        None | Some(Value::Null) => return None,
        Some(Value::String(url)) if has_one => address::check(state, kind, url).await,
        Some(_) if has_one => Err("invalid_format"),
        Some(_) => Err("not_allowed"),
    };
    checked.map_err(|code| v.error("url", code)).ok()
}

/// What nobody reads again but the sender.
fn seal(state: &AppState, channel_id: Uuid, name: &str, plain: &str) -> AppResult<Sealed> {
    state.keyring.seal(plain.as_bytes(), Aad::AlertChannel { channel_id, name })
}

pub async fn create_channel(state: &AppState, caller: &Caller, workspace_id: Uuid, req: Value) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AlertAdmin)?;
    let mut v = Validator::new();
    let kind = req["type"].as_str().unwrap_or_default().to_owned();
    match kind.as_str() {
        "email" => {}
        "telegram" if state.config.telegram.is_some() => {}
        "telegram" => v.error("type", "unavailable"),
        "" => v.error("type", "required"),
        other if address::TYPES.contains(&other) => {}
        _ => v.error("type", "invalid_format"),
    }
    let name = channel_name(&mut v, req.get("name"), default_name(&kind));
    let mut addresses: Option<Vec<String>> = None;
    match req.get("addresses") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if kind == "email" => {
            if items.len() > MAX_ADDRESSES {
                v.error("addresses", "too_many");
            }
            let mut list = Vec::new();
            for (i, item) in items.iter().enumerate() {
                let address = v.email(&format!("addresses[{i}]"), item.as_str());
                if !address.is_empty() && !list.contains(&address) {
                    list.push(address);
                }
            }
            if items.is_empty() {
                v.error("addresses", "too_short");
            }
            addresses = Some(list);
        }
        Some(_) if kind != "email" => v.error("addresses", "not_allowed"),
        Some(_) => v.error("addresses", "invalid_format"),
    }
    let (rules, projects) = filters(&mut v, req.get("rules"), req.get("project_ids"));
    let deployments = flag(&mut v, "deployments", req.get("deployments")).unwrap_or_default();
    let approvals = flag(&mut v, "approvals", req.get("approvals")).unwrap_or_default();
    let address = channel_address(state, &mut v, &kind, req.get("url")).await;
    v.finish()?;
    let (rules, projects) = (rules.flatten(), projects.flatten());
    check_projects(state, workspace_id, projects.as_ref()).await?;
    if let Some(list) = &addresses {
        spend_messages(state, caller, workspace_id, list.len())?;
    }

    let id = Uuid::now_v7();
    let url = address.as_ref().map(|a| seal(state, id, "url", &a.url)).transpose()?;
    let secret = if kind == "webhook" { Some(send::new_key()?) } else { None };
    let key = secret.as_ref().map(|s| seal(state, id, "secret", s)).transpose()?;
    let mut tx = state.db.begin().await?;
    // Serializes creations in a workspace: the limit holds.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(workspace_id)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_channels WHERE workspace_id = $1")
        .bind(workspace_id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= MAX_CHANNELS {
        return Err(AppError::field("type", "limit_reached"));
    }
    let (status, link_code, link_expires_at) = if kind == "telegram" {
        let code = crate::crypto::new_opaque_token()?;
        let expires = OffsetDateTime::now_utc() + links::LINK_TTL;
        ("pending", Some(code), Some(expires))
    } else if addresses.is_some() {
        ("pending", None, None)
    } else {
        ("active", None, None)
    };
    let row: ChannelRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO alert_channels (id, workspace_id, type, name, status, addresses, link_code, link_expires_at, \
                                     rules, project_ids, url_hint, url_key_id, url_sealed, secret_key_id, \
                                     secret_sealed, deployments, approvals) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
         RETURNING {CHANNEL_COLUMNS}"
    )))
    .bind(id)
    .bind(workspace_id)
    .bind(&kind)
    .bind(&name)
    .bind(status)
    .bind(&addresses)
    .bind(&link_code)
    .bind(link_expires_at)
    .bind(&rules)
    .bind(&projects)
    .bind(address.as_ref().map(|a| &a.hint))
    .bind(url.as_ref().map(|s| &s.key_id))
    .bind(url.as_ref().map(|s| &s.blob))
    .bind(key.as_ref().map(|s| &s.key_id))
    .bind(key.as_ref().map(|s| &s.blob))
    .bind(deployments)
    .bind(approvals)
    .fetch_one(&mut *tx)
    .await?;
    let mut confirmations = Vec::new();
    for address in addresses.iter().flatten() {
        let token = crate::crypto::new_opaque_token()?;
        sqlx::query("INSERT INTO alert_channel_addresses (channel_id, address, token_hash) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(address)
            .bind(&crate::crypto::sha256(token.as_bytes())[..])
            .execute(&mut *tx)
            .await?;
        confirmations.push((address.clone(), token));
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "alert_channel.created")
            .resource(Resource::new("alert_channel", id, &name))
            .meta(json!({ "type": kind, "host": address.as_ref().map(|a| &a.host),
                          "addresses": addresses.as_ref().map(Vec::len), "rules": rules, "project_ids": projects,
                          "deployments": deployments, "approvals": approvals })),
    )
    .await?;
    tx.commit().await?;
    if kind == "telegram" {
        links::linking();
    }
    send_confirmations(state, workspace_id, &confirmations).await;
    let mut view = channel_view(state, &row);
    if let Some(secret) = secret {
        // Shown this once.
        view["secret"] = json!(secret);
    }
    Ok(view)
}

/// Messages a workspace makes the installation send on demand: its sender
/// and its one Telegram bot are shared by every workspace.
fn spend_messages(state: &AppState, caller: &Caller, workspace_id: Uuid, n: usize) -> AppResult<()> {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    state.limits.alert_message_workspace.check_n(&workspace_id, n)?;
    if let Principal::Account(account) = &caller.principal {
        state.limits.alert_message_account.check_n(&account.account_id, n)?;
    }
    Ok(())
}

async fn send_confirmations(state: &AppState, workspace_id: Uuid, confirmations: &[(String, String)]) {
    if confirmations.is_empty() {
        return;
    }
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let workspace: String = sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or_default();
    let base = state.config.compute.public_api_url.clone().unwrap_or(state.config.public_dashboard_url.clone());
    for (address, token) in confirmations {
        let link = format!("{}/alerts/confirm?token={token}", base.trim_end_matches('/'));
        let text = format!(
            "Someone asked to send the Oxarium alerts of the workspace “{workspace}” to this address.\n\n\
             To receive them, open: {link}\n\nIf you did not expect this, ignore this message."
        );
        let mail = crate::mailer::Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to: address.clone(),
            subject: format!("[Oxarium] Confirm alerts of {workspace}"),
            html: format!(
                "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\"><p>Someone asked to send the \
                 Oxarium alerts of the workspace “{}” to this address.</p><p><a href=\"{link}\">Receive these \
                 alerts</a></p><p>If you did not expect this, ignore this message.</p></body></html>",
                workspace.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
            ),
            text,
        };
        if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
            tracing::warn!(%workspace_id, "alert address confirmation not queued");
        }
    }
}

async fn channel_for(state: &AppState, caller: &Caller, channel_id: Uuid) -> AppResult<ChannelRow> {
    let row: Option<ChannelRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {CHANNEL_COLUMNS} FROM alert_channels WHERE id = $1")))
            .bind(channel_id)
            .fetch_optional(&state.db)
            .await?;
    let row = row.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, row.workspace_id).await?;
    access.require(Action::AlertAdmin)?;
    Ok(row)
}

pub async fn update_channel(state: &AppState, caller: &Caller, channel_id: Uuid, req: Value) -> AppResult<Value> {
    let current = channel_for(state, caller, channel_id).await?;
    let mut v = Validator::new();
    let name = req.get("name").map(|n| channel_name(&mut v, Some(n), &current.name));
    let enabled = match req.get("enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            v.error("enabled", "invalid_format");
            None
        }
    };
    let (rules, projects) = filters(&mut v, req.get("rules"), req.get("project_ids"));
    let deployments = flag(&mut v, "deployments", req.get("deployments"));
    let approvals = flag(&mut v, "approvals", req.get("approvals"));
    let address = match req.get("url") {
        None => None,
        url => channel_address(state, &mut v, &current.kind, url).await,
    };
    v.finish()?;
    if let Some(Some(ids)) = &projects {
        check_projects(state, current.workspace_id, Some(ids)).await?;
    }
    let url = address.as_ref().map(|a| seal(state, channel_id, "url", &a.url)).transpose()?;
    let mut tx = state.db.begin().await?;
    // Another address begins anew, but for the messages that did not arrive at the old one.
    let row: ChannelRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE alert_channels SET name = coalesce($2, name), enabled = coalesce($3, enabled), \
                rules = CASE WHEN $4 THEN $5 ELSE rules END, project_ids = CASE WHEN $6 THEN $7 ELSE project_ids END, \
                deployments = coalesce($8, deployments), approvals = coalesce($9, approvals), \
                url_hint = coalesce($10, url_hint), url_key_id = coalesce($11, url_key_id), \
                url_sealed = coalesce($12, url_sealed), \
                failures = CASE WHEN $12 IS NULL THEN failures ELSE 0 END, \
                status = CASE WHEN $12 IS NULL THEN status ELSE 'active' END, \
                last_error = CASE WHEN $12 IS NULL THEN last_error END, \
                missed = CASE WHEN $3 IS FALSE THEN 0 ELSE missed END \
          WHERE id = $1 RETURNING {CHANNEL_COLUMNS}"
    )))
    .bind(channel_id)
    .bind(&name)
    .bind(enabled)
    .bind(rules.is_some())
    .bind(rules.clone().flatten())
    .bind(projects.is_some())
    .bind(projects.clone().flatten())
    .bind(deployments)
    .bind(approvals)
    .bind(address.as_ref().map(|a| &a.hint))
    .bind(url.as_ref().map(|s| &s.key_id))
    .bind(url.as_ref().map(|s| &s.blob))
    .fetch_one(&mut *tx)
    .await?;
    if !row.enabled {
        // What waits is not sent weeks later, when somebody turns it on again.
        queue::forget(&mut *tx, channel_id).await?;
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "alert_channel.updated")
            .resource(Resource::new("alert_channel", channel_id, &row.name))
            .meta(json!({ "type": row.kind, "host": address.as_ref().map(|a| &a.host), "enabled": row.enabled,
                          "rules": row.rules, "project_ids": row.project_ids, "deployments": row.deployments,
                          "approvals": row.approvals })),
    )
    .await?;
    tx.commit().await?;
    Ok(channel_view(state, &row))
}

/// Another key for the signatures of a webhook channel; the old one ends at once.
pub async fn new_secret(state: &AppState, caller: &Caller, channel_id: Uuid) -> AppResult<Value> {
    let current = channel_for(state, caller, channel_id).await?;
    if current.kind != "webhook" {
        return Err(AppError::conflict(ErrorCode::Conflict, "Only a webhook channel signs its messages."));
    }
    let secret = send::new_key()?;
    let key = seal(state, channel_id, "secret", &secret)?;
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE alert_channels SET secret_key_id = $2, secret_sealed = $3 WHERE id = $1")
        .bind(channel_id)
        .bind(&key.key_id)
        .bind(&key.blob)
        .execute(&mut *tx)
        .await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(current.workspace_id), "alert_channel.secret_rotated")
            .resource(Resource::new("alert_channel", channel_id, &current.name))
            .meta(json!({ "type": current.kind })),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({ "secret": secret }))
}

pub async fn delete_channel(state: &AppState, caller: &Caller, channel_id: Uuid) -> AppResult<()> {
    let current = channel_for(state, caller, channel_id).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM alert_channels WHERE id = $1").bind(channel_id).execute(&mut *tx).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(current.workspace_id), "alert_channel.deleted")
            .resource(Resource::new("alert_channel", channel_id, &current.name))
            .meta(json!({ "type": current.kind })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Sends a test message now.
pub async fn test_channel(state: &AppState, caller: &Caller, channel_id: Uuid) -> AppResult<Value> {
    let c = channel_for(state, caller, channel_id).await?;
    if c.status == "pending" {
        let telegram = c.kind == "telegram";
        let why = if telegram { "The channel is not linked to a chat yet." } else { "No confirmed address yet." };
        return Ok(json!({ "delivered": false, "error": why }));
    }
    spend_messages(state, caller, c.workspace_id, 1)?;
    let (slug, name): (String, String) = sqlx::query_as("SELECT slug, name FROM workspaces WHERE id = $1")
        .bind(c.workspace_id)
        .fetch_one(&state.db)
        .await?;
    let way: Way = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {WAY} FROM alert_channels c WHERE c.id = $1")))
        .bind(c.id)
        .fetch_one(&state.db)
        .await?;
    let test = Message::one(Fact {
        kind: Kind::Test,
        created_at: OffsetDateTime::now_utc(),
        text: format!("Test message from Oxarium: alerts of the workspace “{name}” arrive here."),
        url: alerts::link(&state.config, &slug, "/alerts"),
        workspace: Workspace { id: c.workspace_id, slug, name },
        project: None,
        environment: None,
        alert: None,
        deployment: None,
        approval: None,
    });
    let result = send::send(state, &way, Uuid::now_v7(), &test, 0).await;
    let noted = match &result {
        Ok(()) => queue::arrived(&state.db, &way, None, 0).await,
        Err(failure) => queue::lost(&state.db, &way, None, failure).await,
    };
    if let Err(e) = noted {
        tracing::warn!(error = %e, %channel_id, "the outcome of an alert test is not noted");
    }
    Ok(json!({ "delivered": result.is_ok(), "error": result.err().map(|f| f.code.sentence()) }))
}
