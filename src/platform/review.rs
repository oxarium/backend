//! Operators review manual platform payments (admin.md "Reviewing manual payments"): the
//! billing project's own review (billing.md BL-05), done by an operator, then settled at once
//! the way a provider's paid notification is (platform-billing.md "Prepaid plans").

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::admin_console::AdminPayment;
use crate::service::billing::admin as billing_admin;
use crate::state::AppState;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    pub decision: Option<String>,
    /// Required to reject; the review's note, mailed to the owners on a rejection.
    pub reason: Option<String>,
}

/// `POST /v1/admin/platform-payments/{id}/review` (operators only; the route checks that).
pub async fn review(
    state: &AppState,
    caller: &Caller,
    payment_id: Uuid,
    req: ReviewRequest,
) -> AppResult<AdminPayment> {
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    let approve = match req.decision.as_deref() {
        Some("approve") => true,
        Some("reject") => false,
        None => return Err(AppError::field("decision", "required")),
        Some(_) => return Err(AppError::field("decision", "invalid_value")),
    };
    let reason = req.reason.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    if reason.as_deref().is_some_and(|r| r.chars().count() > 500) {
        return Err(AppError::field("reason", "too_long"));
    }
    if !approve && reason.is_none() {
        return Err(AppError::field("reason", "required"));
    }
    let link: Option<(Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT workspace_id, currency, status, amount_idr FROM platform_payments WHERE payment_id = $1",
    )
    .bind(payment_id)
    .fetch_optional(&state.db)
    .await?;
    let (workspace_id, currency, status, amount) = link.ok_or_else(AppError::not_found)?;
    if status != "open" {
        return Err(AppError::conflict(ErrorCode::Conflict, "This payment is not waiting for review."));
    }
    // The billing project that holds it; its review answers 409 unless a proof waits.
    let project = super::prepaid::billing_project(state, &currency).await?;
    let decision = billing_admin::ReviewRequest {
        decision: Some(if approve { "approve" } else { "reject" }.to_owned()),
        note: reason.clone(),
    };
    billing_admin::review_in(state, caller, &project, payment_id, decision).await?;
    // Settled now, exactly as a paid notification would be: applied (or credited when it is
    // not what is due), or, rejected, expired.
    super::prepaid::refresh(state, workspace_id).await?;
    let name: String = sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_optional(&state.db)
        .await?
        .unwrap_or_default();
    let action = if approve { "admin.platform_payment.approved" } else { "admin.platform_payment.rejected" };
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(None, action)
            .resource(Resource::new("platform_payment", payment_id, &name))
            .meta(json!({
                "workspace_id": workspace_id,
                "amount": amount,
                "currency": currency,
                "reason": reason,
            })),
    )
    .await?;
    if !approve {
        let amount = super::prepaid::money(amount, &currency);
        let link = format!("{}/w", state.config.public_dashboard_url.trim_end_matches('/'));
        let paragraphs = vec![
            format!("Your transfer of {amount} for {name} on Oxarium was not accepted."),
            format!("Reason: {}", reason.as_deref().unwrap_or("")),
            format!("Nothing was charged for it. You can pay again from your workspaces: {link}"),
        ];
        super::prepaid::mail_to_owners(
            state,
            workspace_id,
            &format!("Your payment for {name} was not accepted"),
            &paragraphs,
        )
        .await;
    }
    let row: repo::admin_console::PaymentRow = sqlx::query_as(
        "SELECT pp.payment_id AS id, pp.workspace_id, COALESCE(w.name, '') AS workspace_name, pp.purpose AS kind, \
                pp.amount_idr, pp.status AS state, pp.created_at, pp.settled_at, pp.expires_at \
           FROM platform_payments pp LEFT JOIN workspaces w ON w.id = pp.workspace_id WHERE pp.payment_id = $1",
    )
    .bind(payment_id)
    .fetch_one(&state.db)
    .await?;
    Ok(AdminPayment::from(row))
}
