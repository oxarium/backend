use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::domain::Role;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::{Workspace, WorkspaceSummary};
use crate::policy::{Action, workspace_access};
use crate::principal::{AccountPrincipal, Caller, Principal};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{NAME_MAX, Validator, slugify};

#[derive(Debug, Default, Deserialize)]
pub struct NameRequest {
    pub name: Option<String>,
    /// `PATCH`: the billing currency, until the first platform payment.
    pub currency: Option<String>,
}

/// `POST /v1/workspaces`: a name and, with platform billing on, the plan to start on.
#[derive(Debug, Default, Deserialize)]
pub struct CreateRequest {
    pub name: Option<String>,
    pub plan: Option<String>,
    /// `IDR` or `USD` (platform-billing.md "Currencies"); default from `Accept-Language`.
    pub currency: Option<String>,
}

/// The currency a new workspace pays in: the one asked for, else IDR for an Indonesian
/// `Accept-Language` (`id`, or a tag ending in `-ID`) or none at all (API clients), and USD
/// otherwise.
pub fn pick_currency(asked: Option<&str>, accept_language: Option<&str>) -> AppResult<&'static str> {
    if let Some(asked) = asked {
        return crate::platform::CURRENCIES
            .iter()
            .copied()
            .find(|c| *c == asked)
            .ok_or_else(|| AppError::field("currency", "invalid"));
    }
    let Some(accept_language) = accept_language.filter(|v| !v.trim().is_empty()) else { return Ok("IDR") };
    let indonesian = accept_language.split(',').any(|part| {
        let tag = part.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        tag == "id" || tag.starts_with("id-") || tag.ends_with("-id")
    });
    Ok(if indonesian { "IDR" } else { "USD" })
}

#[derive(Debug, Default, Deserialize)]
pub struct ConfirmNameRequest {
    pub confirm_name: Option<String>,
}

pub fn validate_name(name: Option<&str>) -> AppResult<String> {
    let mut v = Validator::new();
    let name = v.name("name", name, NAME_MAX);
    v.finish()?;
    Ok(name)
}

/// Workspaces of an account, or just the token's own workspace.
pub async fn list(state: &AppState, caller: &Caller) -> AppResult<Vec<Workspace>> {
    match &caller.principal {
        Principal::Account(account) => Ok(repo::workspaces::list_for_account(&state.db, account.account_id).await?),
        Principal::Token(token) => {
            let access = workspace_access(&state.db, &caller.principal, token.workspace_id).await?;
            access.require(Action::WorkspaceRead)?;
            let row = repo::workspaces::get(&state.db, token.workspace_id).await?.ok_or_else(AppError::not_found)?;
            Ok(vec![row.with_role(access.role)])
        }
    }
}

pub async fn create(
    state: &AppState,
    account: &AccountPrincipal,
    caller: &Caller,
    req: CreateRequest,
    accept_language: Option<&str>,
) -> AppResult<Workspace> {
    let name = validate_name(req.name.as_deref())?;
    let currency = if state.config.platform.enabled {
        Some(pick_currency(req.currency.as_deref(), accept_language)?)
    } else {
        None
    };
    // Platform billing on: the plan is chosen now; a paid one is paid before the workspace
    // can hold anything (platform-billing.md "Prepaid plans").
    let paid_plan = if state.config.platform.enabled {
        let plan = req.plan.as_deref().ok_or_else(|| AppError::field("plan", "required"))?;
        if plan == "enterprise" {
            return Err(AppError::new(
                http::StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                "An enterprise plan is set by the platform's operators.",
            ));
        }
        if !crate::platform::service::SELF_SERVE.contains(&plan) {
            return Err(AppError::field("plan", "invalid"));
        }
        let currency = currency.unwrap_or("IDR");
        if state.config.platform.billing_project_for(currency).is_none() && plan != "free" {
            return Err(
                AppError::billing_not_ready().with_detail(format!("Paid plans are not available in {currency} yet."))
            );
        }
        (plan != "free").then(|| plan.to_owned())
    } else {
        None
    };
    let mut tx = state.db.begin().await?;
    // Free workspaces per account (prd.md "Cloud plans").
    if state.config.platform.enabled && paid_plan.is_none() {
        crate::platform::free::ensure_workspace_room(&mut tx, state, account.account_id, None).await?;
    }
    let mut row = repo::workspaces::insert(&mut tx, &name, &slugify(&name)).await?;
    repo::members::insert(&mut *tx, row.id, account.account_id, Role::Owner).await?;
    if let Some(currency) = currency {
        repo::workspaces::set_currency(&mut *tx, row.id, currency).await?;
        row.currency = Some(currency.to_owned());
    }
    if let Some(plan) = &paid_plan {
        crate::platform::prepaid::mark_pending(&mut tx, row.id, plan, time::OffsetDateTime::now_utc()).await?;
        row.status = "pending_payment".into();
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(Some(row.id), "workspace.created").resource(Resource::new("workspace", row.id, &row.name)).meta(
            json!({
                "slug": row.slug,
                "plan": req.plan.filter(|_| state.config.platform.enabled),
                "currency": currency,
            }),
        ),
    )
    .await?;
    tx.commit().await?;
    // Owners must have TOTP (WS-04): the cached `mfa_required` may change.
    state.forget_account_sessions(account.account_id);
    let workspace_id = row.id;
    let mut workspace = row.with_role(Role::Owner);
    if paid_plan.is_some() {
        // The workspace exists either way; when the checkout cannot be made now, the owner
        // pays from the workspaces list (`POST …/plan/checkout`).
        match crate::platform::prepaid::checkout_due(state, workspace_id, &account.email).await {
            Ok(checkout) => workspace.checkout = Some(checkout),
            Err(err) => tracing::error!(error = %err, %workspace_id, "first checkout of a paid workspace failed"),
        }
    }
    Ok(workspace)
}

pub async fn get(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Workspace> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceRead)?;
    let row = repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    Ok(row.with_role(access.role))
}

pub async fn rename(state: &AppState, caller: &Caller, workspace_id: Uuid, req: NameRequest) -> AppResult<Workspace> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceRename)?;
    // A name, a currency, or both; nothing at all is a missing name.
    let name = match (&req.name, &req.currency) {
        (None, Some(_)) => None,
        _ => Some(validate_name(req.name.as_deref())?),
    };
    let currency = match req.currency.as_deref() {
        Some(_) if !state.config.platform.enabled => return Err(AppError::field("currency", "not_supported")),
        Some(asked) => Some(pick_currency(Some(asked), None)?),
        None => None,
    };
    let mut tx = state.db.begin().await?;
    let before = repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    let mut row = before.clone();
    if let Some(name) = &name {
        row = repo::workspaces::rename(&mut *tx, workspace_id, name).await?.ok_or_else(AppError::not_found)?;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(workspace_id), "workspace.renamed")
                .resource(Resource::new("workspace", row.id, &row.name))
                .meta(json!({ "from": before.name, "to": row.name })),
        )
        .await?;
    }
    if let Some(currency) = currency.filter(|c| before.currency.as_deref() != Some(*c)) {
        // Fixed once something was paid; operators can still change it.
        if crate::platform::prepaid::has_paid(&mut *tx, workspace_id).await? {
            return Err(AppError::conflict(
                ErrorCode::Conflict,
                "The currency is fixed after the first payment. Ask the platform's operators to change it.",
            ));
        }
        crate::platform::prepaid::change_currency(
            &mut tx,
            &audit,
            workspace_id,
            &row.name,
            before.currency.as_deref(),
            currency,
        )
        .await?;
        row.currency = Some(currency.to_owned());
    }
    tx.commit().await?;
    Ok(row.with_role(access.role))
}

pub async fn delete(state: &AppState, caller: &Caller, workspace_id: Uuid, req: ConfirmNameRequest) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDelete)?;
    let mut tx = state.db.begin().await?;
    let row = repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    if req.confirm_name.as_deref() != Some(row.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the workspace name exactly to confirm deletion.",
        ));
    }
    // Its app instances leave their nodes with it.
    let effects = crate::service::compute::on_owner_deleting(&mut tx, Some(workspace_id), None, None).await?;
    let audit = AuditCtx::from_caller(caller);
    // The audit log has no foreign keys: this event outlives the workspace.
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "workspace.deleted")
            .resource(Resource::new("workspace", row.id, &row.name))
            .meta(json!({ "slug": row.slug })),
    )
    .await?;
    if repo::databases::live_count(&mut *tx, Some(workspace_id), None, None).await? > 0 {
        return Err(crate::service::databases::has_databases("workspace"));
    }
    repo::workspaces::delete(&mut *tx, workspace_id)
        .await
        .map_err(|err| crate::service::databases::map_owner_delete(err, "workspace"))?;
    effects.commit(state, tx).await?;
    crate::policy::forget_roles();
    state.tokens.remove_where(|t| t.workspace_id == workspace_id);
    Ok(())
}

pub async fn summary(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspaceSummary> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceSummaryRead)?;
    Ok(repo::workspaces::summary(&state.db, workspace_id).await?)
}
