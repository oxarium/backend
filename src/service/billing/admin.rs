//! What the dashboard does with payments (BL-05, BL-08, BL-09, BL-11):
//! lists and details, review of manual transfers, refunds made elsewhere,
//! proofs, subscriptions, entitlements, and the revenue summaries.

use std::collections::HashMap;

use axum::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::access::{self, Entitlement, Subscription, SubscriptionFilter, SubscriptionRow};
use crate::billing::links::Purpose;
use crate::billing::model::{Mode, PaymentStatus, SubscriptionStatus};
use crate::billing::payments::{self, Cause, Event, Filter, Payment, PaymentRow, Proof, Review};
use crate::billing::{connect, ensure_ready};
use crate::domain::EnvironmentKind;
use crate::enduser::Tenant;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::params;
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::projects::ProjectRow;
use crate::service::AuditCtx;
use crate::service::billing::approvals::{self, Held};
use crate::service::billing::connections::{self, Connection};
use crate::service::billing::{checkout, settings};
use crate::service::projects::project_access;
use crate::service::variables::Outcome;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

fn storage_unavailable() -> AppError {
    AppError::database_unavailable().with_detail("Object storage is not configured or did not answer.")
}

use crate::service::billing::connections::slug;

/// The environment a request names, or the project's production one.
async fn environment(
    state: &AppState,
    project: &ProjectRow,
    asked: Option<&str>,
) -> AppResult<(Uuid, EnvironmentKind)> {
    let environments = repo::environments::list(&state.db, project.id).await?;
    let found = match asked.filter(|a| !a.is_empty()) {
        None => environments.iter().find(|e| e.kind == EnvironmentKind::Production),
        Some(raw) => {
            let id = Uuid::try_parse(raw).map_err(|_| AppError::field("environment_id", "invalid_format"))?;
            environments.iter().find(|e| e.id == id)
        }
    };
    found.map(|e| (e.id, e.kind)).ok_or_else(|| AppError::field("environment_id", "not_found"))
}

fn optional_uuid(v: &mut Validator, field: &str, raw: Option<&str>) -> Option<Uuid> {
    let raw = raw.filter(|r| !r.is_empty())?;
    let parsed = Uuid::try_parse(raw).ok();
    if parsed.is_none() {
        v.error(field, "invalid_format");
    }
    parsed
}

// --------------------------------------------------------------- payments

#[derive(Debug, Default, Deserialize)]
pub struct PaymentsQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub environment_id: Option<String>,
    pub status: Option<String>,
    pub user_id: Option<String>,
    pub search: Option<String>,
}

pub async fn payments(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    query: PaymentsQuery,
) -> AppResult<Page<Payment>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingDataRead, project.id)?;
    ensure_ready(state)?;
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let environment_id = optional_uuid(&mut v, "environment_id", query.environment_id.as_deref());
    let user_id = optional_uuid(&mut v, "user_id", query.user_id.as_deref());
    let status = match query.status.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => {
            let parsed = PaymentStatus::parse(raw);
            if parsed.is_none() {
                v.error("status", "invalid_value");
            }
            parsed
        }
    };
    let search = query.search.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if search.is_some_and(|s| s.chars().count() > 100) {
        v.error("search", "too_long");
    }
    v.finish()?;
    // References are upper case, addresses lower: one of the two matches.
    let mut conn = connect(state, project.workspace_id).await?;
    let rows = payments::list(
        &mut conn,
        &Filter {
            project_id: Some(project.id),
            environment_id,
            status,
            user_id,
            search,
            before: page.before,
            limit: page.fetch_limit(),
            named_in: None,
        },
    )
    .await?;
    let data: Vec<Payment> = rows.iter().map(Payment::from).collect();
    Ok(Page::from_rows(data, page, |p| p.id))
}

/// `PaymentDetail` of the contract.
#[derive(Debug, Serialize)]
pub struct PaymentDetail {
    #[serde(flatten)]
    pub payment: Payment,
    pub metadata: Box<RawValue>,
    pub checkout_url: Option<String>,
    pub receipt_url: Option<String>,
    pub review: Option<Review>,
    pub events: Vec<Event>,
    /// Filled by the webhook outbox once it delivers billing events.
    pub deliveries: Vec<crate::service::webhooks::Delivery>,
}

/// The payment `payment_id` of the project, or `404`.
async fn payment_in(state: &AppState, project: &ProjectRow, payment_id: Uuid) -> AppResult<PaymentRow> {
    let mut conn = connect(state, project.workspace_id).await?;
    payments::get(&mut conn, payment_id).await?.filter(|p| p.project_id == project.id).ok_or_else(AppError::not_found)
}

pub async fn payment(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    payment_id: Uuid,
) -> AppResult<PaymentDetail> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingDataRead, project.id)?;
    ensure_ready(state)?;
    let row = payment_in(state, &project, payment_id).await?;
    let events = {
        let mut conn = connect(state, project.workspace_id).await?;
        payments::events(&mut conn, row.id).await?
    };
    let slug = slug(state, project.workspace_id).await?;
    let checkout_url = if row.status.is_open() && row.expires_at > OffsetDateTime::now_utc() {
        Some(checkout::checkout_url(state, &slug, row.id).await?)
    } else {
        None
    };
    let receipt_url =
        if row.receipt_number.is_some() { Some(checkout::receipt_url(state, &slug, row.id).await?) } else { None };
    // The relay names a payment's events by its reference.
    let deliveries = repo::webhooks::deliveries_of_subject(&state.db, row.project_id, &row.reference, "payment.", 50)
        .await?
        .into_iter()
        .map(crate::service::webhooks::Delivery::of)
        .collect();
    Ok(PaymentDetail {
        payment: Payment::from(&row),
        metadata: row.metadata,
        checkout_url,
        receipt_url,
        review: row.review,
        events,
        deliveries,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct ReviewRequest {
    pub decision: Option<String>,
    pub note: Option<String>,
}

/// Approves or rejects a manual transfer (admins, never tokens).
pub async fn review(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    payment_id: Uuid,
    req: ReviewRequest,
) -> AppResult<Payment> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingAdmin, project.id)?;
    review_in(state, caller, &project, payment_id, req).await
}

/// The review once access is checked: the project's admins above, and the platform's
/// operators for platform payments (admin.md "Reviewing manual payments").
pub async fn review_in(
    state: &AppState,
    caller: &Caller,
    project: &crate::repo::projects::ProjectRow,
    payment_id: Uuid,
    req: ReviewRequest,
) -> AppResult<Payment> {
    ensure_ready(state)?;
    let approve = match req.decision.as_deref() {
        Some("approve") => true,
        Some("reject") => false,
        None => return Err(AppError::field("decision", "required")),
        Some(_) => return Err(AppError::field("decision", "invalid_value")),
    };
    let note = req.note.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
    if note.as_deref().is_some_and(|n| n.chars().count() > 500) {
        return Err(AppError::field("note", "too_long"));
    }
    let row = payment_in(state, project, payment_id).await?;
    let not_waiting = || AppError::conflict(ErrorCode::Conflict, "This payment is not waiting for review.");
    if row.status != PaymentStatus::AwaitingReview {
        return Err(not_waiting());
    }
    let decision = Review {
        decision: if approve { "approve" } else { "reject" }.to_owned(),
        note: note.clone(),
        by: caller.actor().name,
        at: OffsetDateTime::now_utc(),
    };
    let mut cause = Cause::new("review");
    cause.review = Some(&decision);
    cause.detail = note.as_deref();
    let done = if approve {
        let slug = slug(state, project.workspace_id).await?;
        checkout::settle(state, project.workspace_id, &slug, &row, &cause).await?
    } else {
        let mut conn = connect(state, project.workspace_id).await?;
        payments::close(&mut conn, row.id, PaymentStatus::Failed, &cause).await?
    };
    let done = done.ok_or_else(not_waiting)?;
    let event = if approve {
        crate::platform::notify::PaymentEvent::Approved
    } else {
        crate::platform::notify::PaymentEvent::Rejected
    };
    crate::platform::notify::payment(state, &done, event).await;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &audit
            .event(
                Some(project.workspace_id),
                if approve { "billing.payment_approved" } else { "billing.payment_rejected" },
            )
            .resource(Resource::new("payment", done.id, &done.reference))
            .project(project.id)
            .meta(json!({ "amount": done.amount, "currency": done.currency, "mode": done.mode })),
    )
    .await?;
    Ok(Payment::from(&done))
}

#[derive(Debug, Default, Deserialize)]
pub struct MarkRefunded {
    pub amount: Option<i64>,
    pub reason: Option<String>,
}

/// Records a refund made outside the platform (admins, never tokens).
/// The same `Idempotency-Key` again answers the payment as it is.
pub async fn mark_refunded(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    payment_id: Uuid,
    key: Option<&str>,
    req: MarkRefunded,
) -> AppResult<Payment> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingAdmin, project.id)?;
    ensure_ready(state)?;
    let key = crate::service::ledgers::idempotency_key(key)?;
    let mut v = Validator::new();
    let amount = req.amount.unwrap_or(0);
    if req.amount.is_none() {
        v.error("amount", "required");
    } else if !crate::billing::model::is_money(amount) {
        v.error("amount", "out_of_range");
    }
    let reason = req.reason.as_deref().map(str::trim).unwrap_or("");
    if reason.is_empty() {
        v.error("reason", "required");
    } else if reason.chars().count() > 200 {
        v.error("reason", "too_long");
    }
    v.finish()?;
    let row = payment_in(state, &project, payment_id).await?;
    {
        let mut conn = connect(state, project.workspace_id).await?;
        if let Some(recorded) = payments::refund_by_key(&mut conn, row.id, key).await? {
            return if recorded == amount { Ok(Payment::from(&row)) } else { Err(AppError::idempotency_key_reused()) };
        }
    }
    if !matches!(row.status, PaymentStatus::Paid | PaymentStatus::PartiallyRefunded) {
        return Err(AppError::conflict(ErrorCode::Conflict, "Only a paid payment can be refunded."));
    }
    if amount > row.amount - row.refunded_amount {
        return Err(AppError::field("amount", "out_of_range"));
    }
    let mut cause = Cause::new("admin");
    cause.detail = Some(reason);
    let slug = slug(state, project.workspace_id).await?;
    let total = row.refunded_amount + amount;
    let done = checkout::refund(state, project.workspace_id, &slug, &row, total, &cause, Some(key))
        .await?
        .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "The payment changed meanwhile; read it again."))?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &audit
            .event(Some(project.workspace_id), "billing.payment_marked_refunded")
            .resource(Resource::new("payment", row.id, &row.reference))
            .project(project.id)
            .meta(json!({ "amount": done.amount, "currency": row.currency, "reason": reason, "mode": row.mode })),
    )
    .await?;
    Ok(Payment::from(&done.payment))
}

// ----------------------------------------------------------------- proofs

/// Stores an uploaded proof of the payment a checkout token names
/// (checked by the caller: size, and the type from its content).
/// The payment of a pay link when it waits for a proof (open, a manual
/// transfer, fewer than 3): looked at before the upload's body is read.
pub async fn proof_wanted(state: &AppState, tenant: &Tenant, token: &str) -> AppResult<PaymentRow> {
    let payment = checkout::payment_of(state, tenant, Purpose::Checkout, token).await?;
    if !payment.status.is_open() || payment.unique_code.is_none() || payment.proofs.len() >= 3 {
        return Err(no_more_proofs());
    }
    Ok(payment)
}

fn no_more_proofs() -> AppError {
    AppError::conflict(ErrorCode::Conflict, "No more proofs can be added to this payment.")
}

/// Stores a proof of `payment` ([`proof_wanted`]); refused when another
/// upload took the last place or the payment closed meanwhile.
pub async fn store_proof(
    state: &AppState,
    tenant: &Tenant,
    payment: &PaymentRow,
    content_type: &str,
    extension: &str,
    file: &[u8],
) -> AppResult<()> {
    let full = no_more_proofs;
    let storage = crate::compute::logs::storage(state).ok_or_else(storage_unavailable)?;
    let key = format!("billing/{}/proofs/{}/{}.{extension}", tenant.workspace_id, payment.id, Uuid::now_v7());
    storage.put(&key, Bytes::copy_from_slice(file)).await.map_err(|err| {
        tracing::warn!(error = %err, "proof upload failed");
        storage_unavailable()
    })?;
    let proof = Proof {
        key,
        content_type: content_type.to_owned(),
        size: i64::try_from(file.len()).unwrap_or(i64::MAX),
        at: OffsetDateTime::now_utc(),
    };
    let mut conn = connect(state, tenant.workspace_id).await?;
    let added = payments::add_proof(&mut conn, payment.id, &proof).await;
    drop(conn);
    let row = match added {
        Ok(Some(row)) => row,
        refused => {
            // Refused (a racing upload took the last place, or the payment closed): the stored
            // object is nobody's, so it goes.
            if let Err(err) = storage.delete_keys(std::slice::from_ref(&proof.key)).await {
                tracing::warn!(error = %err, "an unrecorded proof was not deleted");
            }
            return Err(refused.err().unwrap_or_else(full));
        }
    };
    // A platform payment waits for an operator (platform-billing.md "Operator notifications").
    crate::platform::notify::payment(state, &row, crate::platform::notify::PaymentEvent::AwaitingReview).await;
    // A platform payment now waits for an operator (admin.md "Reviewing manual payments").
    crate::platform::prepaid::awaiting_review(state, payment.id).await;
    Ok(())
}

/// The newest proof of a payment: its content type and bytes. Audited.
pub async fn proof(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    payment_id: Uuid,
) -> AppResult<(String, Bytes)> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingDataRead, project.id)?;
    // A platform payment's proof is a customer's bank document: the operator's billing
    // project shows it to its admins only (operators use the admin console).
    let platform: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_payments WHERE payment_id = $1)")
        .bind(payment_id)
        .fetch_one(&state.db)
        .await?;
    if platform {
        access.require_in_project(Action::BillingAdmin, project.id)?;
    }
    proof_in(state, caller, &project, payment_id).await
}

/// The newest proof once access is checked (also the operators', for platform payments).
pub async fn proof_in(
    state: &AppState,
    caller: &Caller,
    project: &crate::repo::projects::ProjectRow,
    payment_id: Uuid,
) -> AppResult<(String, Bytes)> {
    ensure_ready(state)?;
    let row = payment_in(state, project, payment_id).await?;
    let proof = row.proofs.last().ok_or_else(AppError::not_found)?;
    // Only keys this module wrote for this payment are ever fetched.
    let prefix = format!("billing/{}/proofs/{}/", project.workspace_id, row.id);
    if !proof.key.starts_with(&prefix) {
        return Err(AppError::not_found());
    }
    let storage = crate::compute::logs::storage(state).ok_or_else(storage_unavailable)?;
    let bytes = crate::db::storage::get(state, &storage, &proof.key)
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, "proof download failed");
            storage_unavailable()
        })?
        .ok_or_else(AppError::not_found)?;
    let content_type = match proof.content_type.as_str() {
        "image/jpeg" => "image/jpeg",
        "image/png" => "image/png",
        _ => "application/pdf",
    };
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &audit
            .event(Some(project.workspace_id), "billing.proof_viewed")
            .resource(Resource::new("payment", row.id, &row.reference))
            .project(project.id),
    )
    .await?;
    Ok((content_type.to_owned(), bytes))
}

// ---------------------------------------------------------- subscriptions

/// Rows with the product's name and the price a renewal costs now.
pub async fn subscription_views(
    state: &AppState,
    project_id: Uuid,
    rows: Vec<SubscriptionRow>,
) -> AppResult<Vec<Subscription>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let currency =
        repo::billing::settings(&state.db, project_id).await?.map_or_else(|| "IDR".to_owned(), |s| s.currency);
    let products: HashMap<Uuid, (String, i64)> = repo::billing::products(&state.db, project_id, None)
        .await?
        .into_iter()
        .map(|p| (p.id, (p.name, p.amount.unwrap_or(0))))
        .collect();
    Ok(rows
        .into_iter()
        .map(|row| {
            let (name, amount) = products.get(&row.product_id).map_or(("", 0), |(n, a)| (n.as_str(), *a));
            Subscription::from_row(row, name, amount, &currency)
        })
        .collect())
}

#[derive(Debug, Default, Deserialize)]
pub struct SubscriptionsQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub environment_id: Option<String>,
    pub status: Option<String>,
    pub user_id: Option<String>,
}

pub async fn subscriptions(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    query: SubscriptionsQuery,
) -> AppResult<Page<Subscription>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingDataRead, project.id)?;
    ensure_ready(state)?;
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let environment_id = optional_uuid(&mut v, "environment_id", query.environment_id.as_deref());
    let user_id = optional_uuid(&mut v, "user_id", query.user_id.as_deref());
    let status = match query.status.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => {
            let parsed = SubscriptionStatus::parse(raw);
            if parsed.is_none() {
                v.error("status", "invalid_value");
            }
            parsed
        }
    };
    v.finish()?;
    let rows = {
        let mut conn = connect(state, project.workspace_id).await?;
        access::subscriptions(
            &mut conn,
            &SubscriptionFilter {
                project_id: project.id,
                environment_id,
                status,
                user_id,
                before: page.before,
                limit: page.fetch_limit(),
                named: false,
            },
        )
        .await?
    };
    let data = subscription_views(state, project.id, rows).await?;
    Ok(Page::from_rows(data, page, |s| s.id))
}

/// Cancels a subscription: access stays until the period ends.
pub async fn cancel_subscription(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    subscription_id: Uuid,
) -> AppResult<Subscription> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingAdmin, project.id)?;
    ensure_ready(state)?;
    let row = {
        let mut conn = connect(state, project.workspace_id).await?;
        match access::cancel(&mut conn, project.id, subscription_id, None).await? {
            Some(row) => row,
            None => {
                return Err(if access::subscription_exists(&mut conn, project.id, subscription_id).await? {
                    AppError::conflict(ErrorCode::Conflict, "This subscription has ended already.")
                } else {
                    AppError::not_found()
                });
            }
        }
    };
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &audit
            .event(Some(project.workspace_id), "billing.subscription_canceled")
            .resource(Resource::new("subscription", row.id, &row.entitlement))
            .project(project.id),
    )
    .await?;
    let mut views = subscription_views(state, project.id, vec![row]).await?;
    views.pop().ok_or_else(|| AppError::internal("subscription view missing"))
}

// ----------------------------------------------------------- entitlements

pub async fn entitlements(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    user_id: Uuid,
    environment_id: Option<&str>,
) -> AppResult<Vec<Entitlement>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingDataRead, project.id)?;
    ensure_ready(state)?;
    let (environment_id, _) = environment(state, &project, environment_id).await?;
    let mut conn = connect(state, project.workspace_id).await?;
    Ok(access::entitlements(&mut conn, environment_id, user_id, None).await?)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct EntitlementChange {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment_id: Option<String>,
}

/// Grants or revokes by hand; answers what the user has afterwards.
pub async fn change_entitlement(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    user_id: Uuid,
    req: EntitlementChange,
) -> AppResult<Outcome<Vec<Entitlement>>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EntitlementWrite, project.id)?;
    ensure_ready(state)?;
    let request = caller.principal.is_token().then(|| req.clone());
    let mut v = Validator::new();
    let name = req.entitlement.unwrap_or_default();
    if name.is_empty() {
        v.error("entitlement", "required");
    } else if !crate::service::billing::products::is_key(&name) {
        v.error("entitlement", "invalid_format");
    }
    let grant = match req.action.as_deref() {
        Some("grant") => true,
        Some("revoke") => false,
        None => {
            v.error("action", "required");
            false
        }
        Some(_) => {
            v.error("action", "invalid_value");
            false
        }
    };
    let now = OffsetDateTime::now_utc();
    let expires_at = match req.expires_at.as_deref().filter(|e| !e.is_empty()) {
        None => None,
        Some(raw) => match OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339) {
            Ok(at) if at > now => Some(at),
            Ok(_) => {
                v.error("expires_at", "out_of_range");
                None
            }
            Err(_) => {
                v.error("expires_at", "invalid_format");
                None
            }
        },
    };
    let reason = req.reason.as_deref().map(str::trim).unwrap_or("").to_owned();
    if reason.is_empty() {
        v.error("reason", "required");
    } else if reason.chars().count() > 200 {
        v.error("reason", "too_long");
    }
    v.finish()?;
    let (environment_id, _) = environment(state, &project, req.environment_id.as_deref()).await?;
    let mut conn = connect(state, project.workspace_id).await?;
    if let Some(change) = request {
        if !access::user_exists(&mut conn, user_id).await? {
            return Err(AppError::not_found());
        }
        drop(conn);
        let until = expires_at.map(|at| format!(" until {at}")).unwrap_or_default();
        let detail = format!("{} {name} for user {user_id}{until}: {reason}", if grant { "grant" } else { "revoke" });
        let held = Held::Entitlement { project_id: project.id, user_id, change };
        let approval =
            approvals::hold(state, caller, project.workspace_id, Some(project.id), held, detail, None).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    if grant {
        if !access::grant(&mut conn, project.id, environment_id, user_id, &name, expires_at, &reason).await? {
            return Err(AppError::not_found());
        }
    } else {
        if !access::user_exists(&mut conn, user_id).await? {
            return Err(AppError::not_found());
        }
        access::revoke(&mut conn, environment_id, user_id, &name, &reason).await?;
    }
    let now_has = access::entitlements(&mut conn, environment_id, user_id, None).await?;
    drop(conn);
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &audit
            .event(
                Some(project.workspace_id),
                if grant { "billing.entitlement_granted" } else { "billing.entitlement_revoked" },
            )
            .resource(Resource::new("end_user", user_id, &name))
            .project(project.id)
            .meta(json!({ "entitlement": name, "environment_id": environment_id, "reason": reason })),
    )
    .await?;
    Ok(Outcome::Applied(now_has))
}

// -------------------------------------------------------------- summaries

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Revenue {
    pub today: i64,
    pub last_30d: i64,
    pub previous_30d: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaymentCounts {
    pub paid_30d: i64,
    pub pending: i64,
    pub failed_30d: i64,
}

/// `BillingSummary` of the contract.
#[derive(Debug, Serialize)]
pub struct Summary {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub currency: String,
    pub mode: Mode,
    pub connections: Vec<Connection>,
    pub revenue: Revenue,
    pub payments: PaymentCounts,
    pub awaiting_review: i64,
    pub active_subscriptions: i64,
    pub daily: Vec<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub as_of: OffsetDateTime,
}

#[derive(Deserialize)]
struct SummaryRow {
    revenue: Revenue,
    payments: PaymentCounts,
    awaiting_review: i64,
    active_subscriptions: i64,
    daily: Vec<i64>,
}

/// $1 environment, $2 mode, $3 currency, $4 project. Revenue is what was
/// paid less what was refunded, by the UTC day it happened.
const SUMMARY_SQL: &str = "\
WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today), \
r AS ( \
    SELECT d.day, d.paid_amount, d.paid_count, d.refunded_amount, d.failed_count \
      FROM billing.revenue_daily d, t \
     WHERE d.environment_id = $1::uuid AND d.mode = $2 AND d.currency = $3 AND d.day > t.today - 60 \
) \
SELECT jsonb_build_object( \
    'revenue', jsonb_build_object( \
        'today', (SELECT COALESCE(sum(r.paid_amount - r.refunded_amount), 0)::bigint FROM r, t WHERE r.day = t.today), \
        'last_30d', (SELECT COALESCE(sum(r.paid_amount - r.refunded_amount), 0)::bigint FROM r, t \
                      WHERE r.day > t.today - 30), \
        'previous_30d', (SELECT COALESCE(sum(r.paid_amount - r.refunded_amount), 0)::bigint FROM r, t \
                          WHERE r.day <= t.today - 30)), \
    'payments', jsonb_build_object( \
        'paid_30d', (SELECT COALESCE(sum(r.paid_count), 0)::bigint FROM r, t WHERE r.day > t.today - 30), \
        'failed_30d', (SELECT COALESCE(sum(r.failed_count), 0)::bigint FROM r, t WHERE r.day > t.today - 30), \
        'pending', (SELECT count(*) FROM billing.payments p \
                     WHERE p.project_id = $4::uuid AND p.status = 'pending' AND p.environment_id = $1::uuid \
                       AND p.mode = $2 AND p.expires_at > now())), \
    'awaiting_review', (SELECT count(*) FROM billing.payments p \
                         WHERE p.project_id = $4::uuid AND p.status = 'awaiting_review' \
                           AND p.environment_id = $1::uuid AND p.mode = $2), \
    'active_subscriptions', (SELECT count(*) FROM billing.subscriptions s \
                              WHERE s.project_id = $4::uuid AND s.environment_id = $1::uuid \
                                AND s.status IN ('active', 'ending')), \
    'daily', (SELECT jsonb_agg(COALESCE(r.paid_amount, 0) ORDER BY g.day) \
                FROM t, generate_series(t.today - 29, t.today, interval '1 day') AS g(day) \
                LEFT JOIN r ON r.day = g.day::date))";

/// The mode an environment's numbers are shown for: what a checkout there
/// would use, or the environment's usual one while nothing is connected.
fn shown_mode(kind: EnvironmentKind, allow_test: bool, rows: &[repo::billing::ConnectionRow]) -> Mode {
    let production = kind == EnvironmentKind::Production;
    checkout::mode_for(if production { "production" } else { "preview" }, allow_test, rows).unwrap_or(if production {
        Mode::Live
    } else {
        Mode::Test
    })
}

pub async fn summary(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    environment_id: Option<&str>,
) -> AppResult<Summary> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingRead, project.id)?;
    ensure_ready(state)?;
    let (environment_id, kind) = environment(state, &project, environment_id).await?;
    let config = settings::ensure(state, &project).await?;
    let rows = connections::in_effect(state, project.workspace_id, project.id).await?;
    let mode = shown_mode(kind, config.allow_test_in_production, &rows);
    let slug = slug(state, project.workspace_id).await?;
    let shown = rows
        .iter()
        .filter(|row| row.mode == mode.as_str())
        .map(|row| connections::view(state, &slug, row.clone()))
        .collect();
    let mut conn = connect(state, project.workspace_id).await?;
    let numbers: SummaryRow =
        conn.query_one(SUMMARY_SQL, params![environment_id, mode, config.currency, project.id]).await?;
    Ok(Summary {
        project_id: project.id,
        environment_id,
        currency: config.currency,
        mode,
        connections: shown,
        revenue: numbers.revenue,
        payments: numbers.payments,
        awaiting_review: numbers.awaiting_review,
        active_subscriptions: numbers.active_subscriptions,
        daily: numbers.daily,
        as_of: OffsetDateTime::now_utc(),
    })
}

#[derive(Debug, Serialize)]
pub struct CurrencyRevenue {
    pub currency: String,
    pub revenue: Revenue,
}

#[derive(Debug, Serialize)]
pub struct ProjectRevenue {
    pub project_id: Uuid,
    pub name: String,
    pub currency: String,
    pub revenue: Revenue,
    pub active_subscriptions: i64,
    pub awaiting_review: i64,
}

/// `WorkspaceBillingSummary` of the contract (live payments only).
#[derive(Debug, Serialize)]
pub struct WorkspaceSummary {
    pub workspace_id: Uuid,
    pub by_currency: Vec<CurrencyRevenue>,
    pub by_project: Vec<ProjectRevenue>,
    pub awaiting_review: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub as_of: OffsetDateTime,
}

#[derive(Deserialize)]
struct ProjectNumbers {
    project_id: Uuid,
    currency: String,
    #[serde(flatten)]
    revenue: Revenue,
}

#[derive(Deserialize)]
struct WorkspaceNumbers {
    revenue: Vec<ProjectNumbers>,
    review: HashMap<Uuid, i64>,
    subscriptions: HashMap<Uuid, i64>,
}

const WORKSPACE_SUMMARY_SQL: &str = "\
WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today) \
SELECT jsonb_build_object( \
    'revenue', (SELECT COALESCE(jsonb_agg(to_jsonb(x)), '[]'::jsonb) FROM ( \
        SELECT d.project_id, d.currency, \
               COALESCE(sum(d.paid_amount - d.refunded_amount) FILTER (WHERE d.day = t.today), 0)::bigint AS today, \
               COALESCE(sum(d.paid_amount - d.refunded_amount) FILTER (WHERE d.day > t.today - 30), 0)::bigint \
                   AS last_30d, \
               COALESCE(sum(d.paid_amount - d.refunded_amount) FILTER (WHERE d.day <= t.today - 30), 0)::bigint \
                   AS previous_30d \
          FROM billing.revenue_daily d, t WHERE d.mode = 'live' AND d.day > t.today - 60 \
         GROUP BY d.project_id, d.currency) x), \
    'review', (SELECT COALESCE(jsonb_object_agg(x.project_id, x.n), '{}'::jsonb) FROM ( \
        SELECT p.project_id, count(*) AS n FROM billing.payments p \
         WHERE p.status = 'awaiting_review' AND p.mode = 'live' GROUP BY p.project_id) x), \
    'subscriptions', (SELECT COALESCE(jsonb_object_agg(x.project_id, x.n), '{}'::jsonb) FROM ( \
        SELECT s.project_id, count(*) AS n FROM billing.subscriptions s \
         WHERE s.status IN ('active', 'ending') GROUP BY s.project_id) x))";

pub async fn workspace_summary(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspaceSummary> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingRead)?;
    ensure_ready(state)?;
    let projects = repo::projects::list(&state.db, workspace_id, access.project_filter(), None, 1000).await?;
    let numbers: WorkspaceNumbers = {
        let mut conn = connect(state, workspace_id).await?;
        conn.query_one(WORKSPACE_SUMMARY_SQL, Vec::new()).await?
    };
    let mut by_currency: Vec<CurrencyRevenue> = Vec::new();
    let mut by_project = Vec::with_capacity(projects.len());
    let mut awaiting_review = 0;
    for project in projects.iter().map(|shown| &shown.project) {
        let mut rows = numbers.revenue.iter().filter(|r| r.project_id == project.id).peekable();
        let review = numbers.review.get(&project.id).copied().unwrap_or(0);
        let subscriptions = numbers.subscriptions.get(&project.id).copied().unwrap_or(0);
        awaiting_review += review;
        if rows.peek().is_none() {
            by_project.push(ProjectRevenue {
                project_id: project.id,
                name: project.name.clone(),
                currency: "IDR".to_owned(),
                revenue: Revenue::default(),
                active_subscriptions: subscriptions,
                awaiting_review: review,
            });
        }
        for row in rows {
            match by_currency.iter_mut().find(|c| c.currency == row.currency) {
                Some(sum) => {
                    sum.revenue.today += row.revenue.today;
                    sum.revenue.last_30d += row.revenue.last_30d;
                    sum.revenue.previous_30d += row.revenue.previous_30d;
                }
                None => by_currency.push(CurrencyRevenue { currency: row.currency.clone(), revenue: row.revenue }),
            }
            by_project.push(ProjectRevenue {
                project_id: project.id,
                name: project.name.clone(),
                currency: row.currency.clone(),
                revenue: row.revenue,
                active_subscriptions: subscriptions,
                awaiting_review: review,
            });
        }
    }
    Ok(WorkspaceSummary { workspace_id, by_currency, by_project, awaiting_review, as_of: OffsetDateTime::now_utc() })
}
