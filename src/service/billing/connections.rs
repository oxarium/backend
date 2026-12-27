//! Payment connections (BL-01, BL-02): a workspace's defaults and the
//! projects' own. Credentials are checked with the provider, sealed, and
//! never returned.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::ensure_ready;
use crate::billing::model::{Method, Mode, ProviderKind};
use crate::billing::provider::{self, Credentials, Ctx, ProviderError};
use crate::crypto::Aad;
use crate::enduser;
use crate::error::{AppError, AppResult, FieldError};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo::billing::{ConnectionRow, ConnectionWrite};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::billing::approvals::{self, Held};
use crate::service::projects::project_access;
use crate::service::variables::Outcome;
use crate::state::AppState;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BankAccount {
    pub name: String,
    pub account_number: String,
    pub account_holder: String,
}

/// `PaymentConnection` of the contract.
#[derive(Debug, Serialize)]
pub struct Connection {
    pub id: Uuid,
    pub scope: &'static str,
    pub provider: String,
    pub mode: String,
    pub methods: Vec<String>,
    pub status: String,
    pub status_message: Option<String>,
    pub bank: Option<BankAccount>,
    pub notification_url: Option<String>,
    pub has_credentials: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct InEffect {
    pub mode: Mode,
    pub method: Method,
    pub connection_id: Uuid,
    pub provider: String,
    pub scope: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ConnectionList {
    pub data: Vec<Connection>,
    pub in_effect: Vec<InEffect>,
}

fn scope_of(row: &ConnectionRow) -> &'static str {
    if row.project_id.is_some() { "project" } else { "workspace" }
}

/// `https://<sign-in host>/webhooks/<connection_id>`.
pub fn notification_url(state: &AppState, slug: &str, connection_id: Uuid) -> Option<String> {
    enduser::sign_in_url(&state.config, slug).map(|pages| format!("{pages}/webhooks/{connection_id}"))
}

pub fn view(state: &AppState, slug: &str, row: ConnectionRow) -> Connection {
    let scope = scope_of(&row);
    // Stripe's endpoint is registered through its API; nothing to paste.
    let pasted = matches!(row.provider.as_str(), "midtrans" | "xendit");
    Connection {
        id: row.id,
        scope,
        notification_url: pasted.then(|| notification_url(state, slug, row.id)).flatten(),
        status: if row.enabled { row.status } else { "disabled".to_owned() },
        status_message: row.status_message,
        bank: match (row.bank_name, row.bank_account_number, row.bank_account_holder) {
            (Some(name), Some(account_number), Some(account_holder)) => {
                Some(BankAccount { name, account_number, account_holder })
            }
            _ => None,
        },
        has_credentials: row.credentials_sealed.is_some(),
        provider: row.provider,
        mode: row.mode,
        methods: row.methods,
        updated_at: row.updated_at,
    }
}

/// The connections a checkout of the project uses: its own when it has
/// any, the workspace's otherwise (BL-02), enabled ones, in list order.
pub async fn in_effect(state: &AppState, workspace_id: Uuid, project_id: Uuid) -> AppResult<Vec<ConnectionRow>> {
    let own = repo::billing::connections(&state.db, workspace_id, Some(project_id)).await?;
    let rows = if own.is_empty() { repo::billing::connections(&state.db, workspace_id, None).await? } else { own };
    Ok(rows.into_iter().filter(|row| row.enabled).collect())
}

/// The first connection of `rows` that serves `method` in `mode`.
pub fn serving(rows: &[ConnectionRow], mode: Mode, method: Method) -> Option<&ConnectionRow> {
    rows.iter().find(|row| row.mode == mode.as_str() && row.methods.iter().any(|m| m == method.as_str()))
}

fn in_effect_list(rows: &[ConnectionRow]) -> Vec<InEffect> {
    let mut out = Vec::new();
    for mode in Mode::ALL {
        for method in Method::ALL {
            if let Some(row) = serving(rows, *mode, *method) {
                out.push(InEffect {
                    mode: *mode,
                    method: *method,
                    connection_id: row.id,
                    provider: row.provider.clone(),
                    scope: scope_of(row),
                });
            }
        }
    }
    out
}

pub async fn slug(state: &AppState, workspace_id: Uuid) -> AppResult<String> {
    Ok(repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?.slug)
}

pub async fn list_workspace(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<ConnectionList> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingRead)?;
    ensure_ready(state)?;
    let slug = slug(state, workspace_id).await?;
    let rows = repo::billing::connections(&state.db, workspace_id, None).await?;
    Ok(ConnectionList { data: rows.into_iter().map(|row| view(state, &slug, row)).collect(), in_effect: Vec::new() })
}

pub async fn list_project(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<ConnectionList> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingRead, project.id)?;
    ensure_ready(state)?;
    let slug = slug(state, project.workspace_id).await?;
    let own = repo::billing::connections(&state.db, project.workspace_id, Some(project.id)).await?;
    let effective = in_effect(state, project.workspace_id, project.id).await?;
    Ok(ConnectionList {
        data: own.into_iter().map(|row| view(state, &slug, row)).collect(),
        in_effect: in_effect_list(&effective),
    })
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct ConnectionInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bank: Option<BankInput>,
    /// Never serialized: a held request keeps its credentials sealed apart.
    #[serde(skip_serializing)]
    pub credentials: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct BankInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_holder: Option<String>,
}

fn line(field: &str, raw: Option<String>, max: usize, errors: &mut Vec<FieldError>) -> String {
    let value = raw.unwrap_or_default().trim().to_owned();
    if value.is_empty() {
        errors.push(FieldError::new(field, "required"));
    } else if value.chars().count() > max || value.chars().any(char::is_control) {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    value
}

/// The credential names a provider knows (required ones first).
fn credential_names(kind: ProviderKind) -> &'static [&'static str] {
    match kind {
        ProviderKind::Manual => &[],
        ProviderKind::Midtrans => &["server_key"],
        ProviderKind::Xendit => &["secret_key", "callback_token"],
        ProviderKind::Stripe => &["api_key", "webhook_secret"],
    }
}

/// The stored credentials of a connection, opened.
pub fn credentials(state: &AppState, row: &ConnectionRow) -> AppResult<Credentials> {
    match (&row.credentials_key_id, &row.credentials_sealed) {
        (Some(key_id), Some(sealed)) => {
            let plain = state.keyring.open(key_id, sealed, Aad::BillingCredentials { connection_id: row.id })?;
            serde_json::from_slice(&plain).map_err(AppError::internal)
        }
        _ => Ok(Credentials::default()),
    }
}

/// Which scope a request names.
#[derive(Clone, Copy)]
pub enum Scope {
    Workspace(Uuid),
    Project(Uuid),
}

/// (workspace, project) after the permission check for `write` or delete.
async fn authorize(state: &AppState, caller: &Caller, scope: Scope, delete: bool) -> AppResult<(Uuid, Option<Uuid>)> {
    let ids = match scope {
        Scope::Workspace(workspace_id) => {
            let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
            access.require(if delete {
                Action::WorkspaceConnectionDelete
            } else {
                Action::WorkspaceConnectionWrite
            })?;
            (workspace_id, None)
        }
        Scope::Project(project_id) => {
            let (project, access) = project_access(state, caller, project_id).await?;
            let action = if delete { Action::BillingConnectionDelete } else { Action::BillingConnectionWrite };
            access.require_in_project(action, project.id)?;
            (project.workspace_id, Some(project.id))
        }
    };
    ensure_ready(state)?;
    Ok(ids)
}

fn parse_path(provider: &str, mode: &str) -> AppResult<(ProviderKind, Mode)> {
    match (ProviderKind::parse(provider), Mode::parse(mode)) {
        (Some(provider), Some(mode)) => Ok((provider, mode)),
        _ => Err(AppError::not_found()),
    }
}

pub async fn put(
    state: &AppState,
    caller: &Caller,
    scope: Scope,
    provider: &str,
    mode: &str,
    input: ConnectionInput,
) -> AppResult<Outcome<Connection>> {
    let (workspace_id, project_id) = authorize(state, caller, scope, false).await?;
    let (kind, mode) = parse_path(provider, mode)?;
    if caller.principal.is_token() {
        return hold_put(state, caller, workspace_id, project_id, kind, mode, input).await;
    }
    let audit = AuditCtx::from_caller(caller);
    Ok(Outcome::Applied(put_in(state, audit, workspace_id, project_id, kind, mode, input).await?))
}

/// Saves a connection once access is checked: validated, proved with one provider call,
/// sealed and audited as `audit`. Also how the platform's own gateway keys from the
/// environment reach its billing project (platform-billing.md "Gateways").
pub async fn put_in(
    state: &AppState,
    audit: AuditCtx,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    kind: ProviderKind,
    mode: Mode,
    input: ConnectionInput,
) -> AppResult<Connection> {
    let slug = slug(state, workspace_id).await?;
    let existing =
        repo::billing::lock_connection(&state.db, workspace_id, project_id, kind.as_str(), mode.as_str()).await?;
    let id = existing.as_ref().map_or_else(Uuid::now_v7, |row| row.id);

    let mut errors = Vec::new();
    let methods: Vec<String> = match input.methods {
        None => match &existing {
            Some(row) => row.methods.clone(),
            None => kind.methods().iter().map(|m| m.as_str().to_owned()).collect(),
        },
        Some(asked) => {
            let mut methods = Vec::new();
            for raw in &asked {
                match Method::parse(raw).filter(|m| kind.methods().contains(m)) {
                    Some(method) if !methods.iter().any(|m| m == method.as_str()) => {
                        methods.push(method.as_str().to_owned());
                    }
                    Some(_) => {}
                    None => errors.push(FieldError::new("methods", "invalid_value")),
                }
            }
            if asked.is_empty() {
                errors.push(FieldError::new("methods", "required"));
            }
            methods
        }
    };
    let bank = match (kind, input.bank) {
        (ProviderKind::Manual, Some(bank)) => Some(BankAccount {
            name: line("bank.name", bank.name, 60, &mut errors),
            account_number: line("bank.account_number", bank.account_number, 40, &mut errors),
            account_holder: line("bank.account_holder", bank.account_holder, 100, &mut errors),
        }),
        (ProviderKind::Manual, None) => {
            let kept = existing.as_ref().and_then(|row| {
                Some(BankAccount {
                    name: row.bank_name.clone()?,
                    account_number: row.bank_account_number.clone()?,
                    account_holder: row.bank_account_holder.clone()?,
                })
            });
            if kept.is_none() {
                errors.push(FieldError::new("bank", "required"));
            }
            kept
        }
        (_, Some(_)) => {
            errors.push(FieldError::new("bank", "not_allowed"));
            None
        }
        (_, None) => None,
    };
    // Credentials: the given ones, or the stored ones when left out.
    let names = credential_names(kind);
    let stored = match &existing {
        Some(row) => credentials(state, row)?,
        None => Credentials::default(),
    };
    let fresh = input.credentials.is_some();
    let mut creds = match input.credentials {
        None => stored,
        Some(given) => {
            for (name, value) in &given {
                if !names.contains(&name.as_str()) {
                    errors.push(FieldError::new("credentials", "invalid_value"));
                } else if value.is_empty() || value.len() > 500 || value.chars().any(char::is_control) {
                    errors.push(FieldError::new("credentials", "invalid_format"));
                }
            }
            Credentials(given)
        }
    };
    let adapter = provider::provider(kind);
    if adapter.is_some_and(|a| a.required_credentials().iter().any(|name| creds.get(name).is_empty())) {
        errors.push(FieldError::new("credentials", "required"));
    }
    if !errors.is_empty() {
        errors.dedup_by(|a, b| a.field == b.field && a.code == b.code);
        return Err(AppError::validation(errors));
    }

    // One harmless call proves the credentials before anything is saved.
    if let Some(adapter) = adapter {
        let ctx = Ctx { state, mode, credentials: &creds };
        adapter.check(&ctx).await.map_err(check_failed)?;
        if kind == ProviderKind::Stripe && creds.get("webhook_secret").is_empty() {
            let url = notification_url(state, &slug, id).ok_or_else(AppError::billing_not_ready)?;
            let secret = provider::stripe::register_webhook(&ctx, &url).await.map_err(check_failed)?;
            creds.0.insert("webhook_secret".to_owned(), secret);
        }
    }
    let sealed = match adapter {
        Some(_) => {
            let plain = serde_json::to_vec(&creds).map_err(AppError::internal)?;
            Some(state.keyring.seal(&plain, Aad::BillingCredentials { connection_id: id })?)
        }
        None => None,
    };

    let mut tx = state.db.begin().await?;
    let write = ConnectionWrite {
        id,
        workspace_id,
        project_id,
        provider: kind.as_str(),
        mode: mode.as_str(),
        methods: &methods,
        enabled: input.enabled.or(existing.as_ref().map(|row| row.enabled)).unwrap_or(true),
        bank: bank.as_ref().map(|b| (b.name.as_str(), b.account_number.as_str(), b.account_holder.as_str())),
        credentials: sealed.as_ref().map(|s| (s.key_id.as_str(), s.blob.as_slice())),
    };
    let row = match repo::billing::put_connection(&mut *tx, &write).await {
        Ok(row) => row,
        // Two first saves at once: the other one won.
        Err(err) if crate::error::unique_violation(&err).is_some() => {
            return Err(AppError::conflict(
                crate::error::ErrorCode::Conflict,
                "This connection was saved by someone else just now; load it again.",
            ));
        }
        Err(err) => return Err(err.into()),
    };
    let label = format!("{} ({})", row.provider, row.mode);
    let mut event = audit
        .event(
            Some(workspace_id),
            if existing.is_some() { "billing.connection_updated" } else { "billing.connection_created" },
        )
        .resource(Resource::new("payment_connection", row.id, &label))
        .meta(json!({ "provider": row.provider, "mode": row.mode, "scope": scope_of(&row), "methods": row.methods,
                      "enabled": row.enabled, "credentials_changed": fresh }));
    if let Some(project_id) = project_id {
        event = event.project(project_id);
    }
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    // Notifications check the new row at once here; other replicas find it
    // when the cached one does not verify (checkout::notify).
    state.billing.connections.remove(&row.id);
    Ok(view(state, &slug, row))
}

/// A token's connection change, held for approval (`billing.connection`). The
/// credential names are checked now; the credentials themselves are sealed to
/// the approval and checked with the provider when it is approved.
async fn hold_put(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    kind: ProviderKind,
    mode: Mode,
    mut input: ConnectionInput,
) -> AppResult<Outcome<Connection>> {
    let names = credential_names(kind);
    let credentials = input.credentials.take();
    if let Some(given) = &credentials {
        for (name, value) in given {
            if !names.contains(&name.as_str()) {
                return Err(AppError::field("credentials", "invalid_value"));
            }
            if value.is_empty() || value.len() > 500 || value.chars().any(char::is_control) {
                return Err(AppError::field("credentials", "invalid_format"));
            }
        }
    }
    if input.bank.is_some() && kind != ProviderKind::Manual {
        return Err(AppError::field("bank", "not_allowed"));
    }
    let scope = if project_id.is_some() { "project" } else { "workspace" };
    let detail = format!(
        "{} ({}), {scope}: {}",
        kind.as_str(),
        mode.as_str(),
        if credentials.is_some() { "new credentials" } else { "credentials kept" }
    );
    let secret = credentials.map(|c| serde_json::to_vec(&c)).transpose().map_err(AppError::internal)?;
    let held =
        Held::Connection { project_id, provider: kind.as_str().to_owned(), mode: mode.as_str().to_owned(), input };
    let approval = approvals::hold(state, caller, workspace_id, project_id, held, detail, secret).await?;
    Ok(Outcome::HeldForApproval(Box::new(approval)))
}

fn check_failed(err: ProviderError) -> AppError {
    match err {
        ProviderError::Auth(message) | ProviderError::Rejected(message) => AppError::connection_check_failed(message),
        ProviderError::Unavailable(message) => AppError::connection_check_failed(format!(
            "{message}; the credentials could not be checked, so nothing was saved"
        )),
    }
}

pub async fn delete(state: &AppState, caller: &Caller, scope: Scope, provider: &str, mode: &str) -> AppResult<()> {
    let (workspace_id, project_id) = authorize(state, caller, scope, true).await?;
    let (kind, mode) = parse_path(provider, mode)?;
    let mut tx = state.db.begin().await?;
    let row = repo::billing::lock_connection(&mut *tx, workspace_id, project_id, kind.as_str(), mode.as_str())
        .await?
        .ok_or_else(AppError::not_found)?;
    repo::billing::delete_connection(&mut *tx, row.id).await?;
    let audit = AuditCtx::from_caller(caller);
    let label = format!("{} ({})", row.provider, row.mode);
    let mut event = audit
        .event(Some(workspace_id), "billing.connection_deleted")
        .resource(Resource::new("payment_connection", row.id, &label))
        .meta(json!({ "provider": row.provider, "mode": row.mode, "scope": scope_of(&row) }));
    if let Some(project_id) = project_id {
        event = event.project(project_id);
    }
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    state.billing.connections.remove(&row.id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(provider: &str, mode: &str, methods: &[&str], project: bool) -> ConnectionRow {
        ConnectionRow {
            id: Uuid::now_v7(),
            workspace_id: Uuid::nil(),
            project_id: project.then(Uuid::now_v7),
            provider: provider.to_owned(),
            mode: mode.to_owned(),
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            enabled: true,
            status: "connected".to_owned(),
            status_message: None,
            bank_name: None,
            bank_account_number: None,
            bank_account_holder: None,
            credentials_key_id: None,
            credentials_sealed: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn the_first_connection_serving_a_method_wins() {
        let rows = [
            row("midtrans", "test", &["qris"], false),
            row("xendit", "test", &["qris", "virtual_account"], false),
            row("manual", "live", &["manual_transfer"], false),
        ];
        assert_eq!(serving(&rows, Mode::Test, Method::Qris).map(|r| r.provider.as_str()), Some("midtrans"));
        assert_eq!(serving(&rows, Mode::Test, Method::VirtualAccount).map(|r| r.provider.as_str()), Some("xendit"));
        assert_eq!(serving(&rows, Mode::Live, Method::Qris).map(|r| r.provider.as_str()), None);
        let list = in_effect_list(&rows);
        let pairs: Vec<(Mode, Method, &str)> = list.iter().map(|e| (e.mode, e.method, e.provider.as_str())).collect();
        assert_eq!(
            pairs,
            [
                (Mode::Test, Method::Qris, "midtrans"),
                (Mode::Test, Method::VirtualAccount, "xendit"),
                (Mode::Live, Method::ManualTransfer, "manual"),
            ]
        );
    }
}
