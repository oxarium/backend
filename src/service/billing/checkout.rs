//! Checkout (BL-04, BL-05, BL-07): a project backend creates a payment,
//! the payer chooses a method on our page, the provider notifies, and the
//! provider's own answer decides. Reconciliation is the same lookup on a
//! timer.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::links::{self, Purpose};
use crate::billing::model::{Method, Mode, PaymentStatus, ProductKind, ProviderKind, is_money};
use crate::billing::payments::{self, Cause, Grants, Mail, NewPayment, Payment, PaymentRow};
use crate::billing::provider::{
    self, Ctx, Instructions, NewTransaction, NotificationError, ProviderError, RemoteState, RemoteStatus, Target,
    Transaction,
};
use crate::billing::{connect, ensure_ready};
use crate::crypto::sha256;
use crate::enduser::{self, Tenant};
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::repo;
use crate::repo::billing::{ConnectionRow, ProductRow};
use crate::repo::enduser::SecretKeyOwner;
use crate::service::billing::products::credit_for;
use crate::service::billing::{connections, settings};
use crate::state::AppState;

/// Open payments a user may have in one project (billing.md "Limits").
pub const MAX_OPEN_PER_USER: i64 = 10;
const METADATA_MAX: usize = 2048;
const URL_MAX: usize = 2000;

#[derive(Debug, Default, Deserialize)]
pub struct Customer {
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CheckoutRequest {
    pub product: Option<String>,
    pub user_id: Option<String>,
    pub customer: Option<Customer>,
    pub amount: Option<i64>,
    pub success_url: Option<String>,
    pub cancel_url: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct Checkout {
    pub checkout_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub payment: Payment,
}

/// The mode a checkout of this environment uses: previews always `test`;
/// production `live`, or `test` when the project allows it and has no
/// live connection. `None`: no connection in effect.
pub fn mode_for(environment_kind: &str, allow_test_in_production: bool, rows: &[ConnectionRow]) -> Option<Mode> {
    let has = |mode: Mode| rows.iter().any(|row| row.mode == mode.as_str());
    if environment_kind == "production" {
        if has(Mode::Live) {
            Some(Mode::Live)
        } else {
            (allow_test_in_production && has(Mode::Test)).then_some(Mode::Test)
        }
    } else {
        has(Mode::Test).then_some(Mode::Test)
    }
}

/// An absolute `https` URL (or `http` to localhost, for development).
fn return_url(field: &str, raw: Option<String>, errors: &mut Vec<FieldError>) -> Option<String> {
    let raw = raw.filter(|r| !r.is_empty())?;
    let ok = raw.len() <= URL_MAX
        && raw.parse::<url::Url>().is_ok_and(|url| {
            let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
            (url.scheme() == "https" || (url.scheme() == "http" && local))
                && url.username().is_empty()
                && url.password().is_none()
        });
    if !ok {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    Some(raw)
}

fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.rsplit_once('@') else { return false };
    value.len() <= 254
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && value.chars().all(|c| !c.is_whitespace() && !c.is_control())
}

/// The amount and the grants of a payment of `product`.
fn price(product: &ProductRow, asked: Option<i64>, errors: &mut Vec<FieldError>) -> (i64, Grants) {
    let mut grants = Grants {
        entitlement: product.entitlement.clone(),
        access_days: product.access_days,
        interval: product.interval.as_deref().and_then(crate::billing::model::Interval::parse),
        grace_days: product.grace_days,
        ledger: product.ledger.clone(),
        credit: product.credit,
    };
    let amount = match (product.amount, product.rate_micros) {
        (Some(fixed), _) => {
            if asked.is_some_and(|a| a != fixed) {
                errors.push(FieldError::new("amount", "not_allowed"));
            }
            fixed
        }
        (None, Some(rate)) => {
            let range =
                product.min_amount.unwrap_or(1)..=product.max_amount.unwrap_or(crate::billing::model::MONEY_MAX);
            match asked {
                None => {
                    errors.push(FieldError::new("amount", "required"));
                    0
                }
                Some(amount) if !is_money(amount) || !range.contains(&amount) => {
                    errors.push(FieldError::new("amount", "out_of_range"));
                    0
                }
                Some(amount) => {
                    grants.credit = credit_for(amount, rate);
                    if grants.credit.is_none() {
                        errors.push(FieldError::new("amount", "out_of_range"));
                    }
                    amount
                }
            }
        }
        (None, None) => 0,
    };
    (amount, grants)
}

pub async fn checkout_url(state: &AppState, slug: &str, payment_id: Uuid) -> AppResult<String> {
    let issuer = enduser::issuer(&state.config, slug).ok_or_else(AppError::billing_not_ready)?;
    let token = links::token(&links::key(state).await?, Purpose::Checkout, payment_id)?;
    Ok(format!("{issuer}/pay/{token}"))
}

/// A subscription's renewal link (billing.md "Subscriptions").
pub async fn renew_url(state: &AppState, slug: &str, subscription_id: Uuid) -> AppResult<String> {
    let issuer = enduser::issuer(&state.config, slug).ok_or_else(AppError::billing_not_ready)?;
    let token = links::token(&links::key(state).await?, Purpose::Renew, subscription_id)?;
    Ok(format!("{issuer}/renew/{token}"))
}

/// What renewing a subscription costs now. `None`: its product is no
/// longer an active subscription with a price.
pub struct Renewal {
    pub subscription: crate::billing::access::SubscriptionRow,
    pub offer: Option<(ProductRow, i64, String)>,
}

/// The subscription a renewal token names, and its price now.
pub async fn renewal(state: &AppState, tenant: &Tenant, token: &str) -> AppResult<Renewal> {
    ensure_ready(state)?;
    let id = links::open(&links::key(state).await?, Purpose::Renew, token).ok_or_else(AppError::not_found)?;
    let mut conn = connect(state, tenant.workspace_id).await?;
    let subscription = crate::billing::access::subscription(&mut conn, id).await?.ok_or_else(AppError::not_found)?;
    drop(conn);
    let product = repo::billing::product(&state.db, subscription.product_id).await?.filter(|p| {
        p.active && p.kind == "subscription" && p.amount.is_some() && p.project_id == subscription.project_id
    });
    let offer = match product {
        Some(product) => {
            let project =
                repo::projects::get(&state.db, subscription.project_id).await?.ok_or_else(AppError::not_found)?;
            let config = settings::ensure(state, &project).await?;
            let amount = product.amount.unwrap_or_default();
            Some((product, amount, config.currency))
        }
        None => None,
    };
    Ok(Renewal { subscription, offer })
}

/// The renewal button: a payment for the subscription's user at the
/// current price, the same one for every click in the period. Returns the
/// payment's checkout token.
pub async fn create_renewal(state: &AppState, tenant: &Tenant, token: &str) -> AppResult<String> {
    let Renewal { subscription: sub, offer } = renewal(state, tenant, token).await?;
    let (product, _, currency) = offer.ok_or_else(|| AppError::not_found().with_detail("Renewal is not available."))?;
    if let Some(rate) = &state.billing.checkout_rate {
        rate.check(&sub.project_id)?;
    }
    let mut errors = Vec::new();
    let (amount, grants) = price(&product, None, &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let environment =
        repo::environments::get_ref(&state.db, sub.environment_id).await?.ok_or_else(AppError::not_found)?;
    let project = repo::projects::get(&state.db, sub.project_id).await?.ok_or_else(AppError::not_found)?;
    let config = settings::ensure(state, &project).await?;
    let rows = connections::in_effect(state, tenant.workspace_id, sub.project_id).await?;
    let mode = mode_for(environment.kind.as_str(), config.allow_test_in_production, &rows)
        .ok_or_else(AppError::no_payment_connection)?;
    let key = format!("renew-{}-{}", sub.id, sub.current_period_end.unix_timestamp());
    let metadata = serde_json::json!({ "renewal_of": sub.id });
    let hash_text = format!("renew\n{}\n{}\n{amount}\n{}", sub.id, product.id, product.price_version);
    let request_hash = data_encoding::HEXLOWER.encode(&sha256(hash_text.as_bytes()));
    let mut conn = connect(state, tenant.workspace_id).await?;
    let (row, replayed) = payments::create(
        &mut conn,
        &NewPayment {
            project_id: sub.project_id,
            environment_id: sub.environment_id,
            reference_prefix: &config.reference_prefix,
            mode,
            amount,
            currency: &currency,
            product_id: product.id,
            product_key: &product.key,
            product_name: &product.name,
            kind: ProductKind::Subscription,
            price_version: product.price_version,
            grants: &grants,
            user_id: Some(sub.user_id),
            customer_email: None,
            customer_name: None,
            metadata: &metadata,
            success_url: None,
            cancel_url: None,
            idempotency_key: Some(&key),
            request_hash: &request_hash,
            max_open: MAX_OPEN_PER_USER,
            named_in: None,
        },
    )
    .await?;
    drop(conn);
    if !replayed {
        if !config.locked {
            repo::billing::lock_settings(&state.db, sub.project_id).await?;
        }
        crate::billing::touch_open(state, tenant.workspace_id).await;
        crate::billing::jobs::relay_soon(state, tenant.workspace_id);
    }
    links::token(&links::key(state).await?, Purpose::Checkout, row.id)
}

pub async fn receipt_url(state: &AppState, slug: &str, payment_id: Uuid) -> AppResult<String> {
    let issuer = enduser::issuer(&state.config, slug).ok_or_else(AppError::billing_not_ready)?;
    let token = links::token(&links::key(state).await?, Purpose::Receipt, payment_id)?;
    Ok(format!("{issuer}/receipts/{token}"))
}

/// `POST /v1/checkouts` (server API). The bool: answered from an earlier
/// request with the same `Idempotency-Key`.
pub async fn create(
    state: &AppState,
    tenant: &Tenant,
    owner: &SecretKeyOwner,
    key: Option<&str>,
    req: CheckoutRequest,
) -> AppResult<(Checkout, bool)> {
    ensure_ready(state)?;
    if let Some(rate) = &state.billing.checkout_rate {
        rate.check(&owner.project_id)?;
    }
    let key = key.map(|k| crate::service::ledgers::idempotency_key(Some(k))).transpose()?;
    let mut errors = Vec::new();
    let product_key = req.product.unwrap_or_default();
    if product_key.is_empty() {
        errors.push(FieldError::new("product", "required"));
    }
    let user_id = match req.user_id.as_deref() {
        None => None,
        Some(raw) => {
            let parsed = Uuid::try_parse(raw).ok();
            if parsed.is_none() {
                errors.push(FieldError::new("user_id", "invalid_format"));
            }
            parsed
        }
    };
    let (email, name) = match req.customer {
        Some(customer) => {
            let email = customer.email.map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty());
            if email.as_deref().is_some_and(|e| !is_email(e)) {
                errors.push(FieldError::new("customer.email", "invalid_format"));
            }
            let name = customer.name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
            if name.as_deref().is_some_and(|n| n.chars().count() > 200 || n.chars().any(char::is_control)) {
                errors.push(FieldError::new("customer.name", "invalid_format"));
            }
            (email, name)
        }
        None => (None, None),
    };
    if user_id.is_none() && email.is_none() && req.user_id.is_none() {
        errors.push(FieldError::new("user_id", "required"));
    }
    let success_url = return_url("success_url", req.success_url, &mut errors);
    let cancel_url = return_url("cancel_url", req.cancel_url, &mut errors);
    let metadata = req.metadata.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    if !metadata.is_object() || metadata.to_string().len() > METADATA_MAX {
        errors.push(FieldError::new("metadata", "too_long"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let product = repo::billing::product_by_key(&state.db, owner.project_id, &product_key)
        .await?
        .filter(|p| p.active)
        .ok_or_else(|| AppError::not_found().with_detail("No active product with this key."))?;
    let kind = ProductKind::parse(&product.kind).ok_or_else(|| AppError::internal("unknown product kind"))?;
    // A top-up paid in a preview credits the previews' balance (its
    // settlement chooses by the payment's environment); it waits for their
    // tables like every other ledger call of a preview.
    if kind == ProductKind::TopUp {
        crate::billing::money_of(state, owner.workspace_id, owner).await?;
    }
    if user_id.is_none() && kind != ProductKind::OneTime {
        return Err(AppError::user_required());
    }
    let (amount, grants) = price(&product, req.amount, &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let project = repo::projects::get(&state.db, owner.project_id).await?.ok_or_else(AppError::not_found)?;
    let config = settings::ensure(state, &project).await?;
    let rows = connections::in_effect(state, owner.workspace_id, owner.project_id).await?;
    let mode = mode_for(&owner.environment_kind, config.allow_test_in_production, &rows)
        .ok_or_else(AppError::no_payment_connection)?;

    let hash_text = format!(
        "{}\n{}\n{}\n{}\n{amount}\n{}\n{}\n{metadata}",
        owner.environment_id,
        product.id,
        user_id.map(|u| u.to_string()).unwrap_or_default(),
        email.as_deref().unwrap_or(""),
        success_url.as_deref().unwrap_or(""),
        cancel_url.as_deref().unwrap_or(""),
    );
    let request_hash = data_encoding::HEXLOWER.encode(&sha256(hash_text.as_bytes()));
    let mut conn = connect(state, owner.workspace_id).await?;
    let (row, replayed) = payments::create(
        &mut conn,
        &NewPayment {
            project_id: owner.project_id,
            environment_id: owner.environment_id,
            reference_prefix: &config.reference_prefix,
            mode,
            amount,
            currency: &config.currency,
            product_id: product.id,
            product_key: &product.key,
            product_name: &product.name,
            kind,
            price_version: product.price_version,
            grants: &grants,
            user_id,
            customer_email: email.as_deref(),
            customer_name: name.as_deref(),
            metadata: &metadata,
            success_url: success_url.as_deref(),
            cancel_url: cancel_url.as_deref(),
            idempotency_key: key,
            request_hash: &request_hash,
            max_open: MAX_OPEN_PER_USER,
            named_in: Some(owner.project_id),
        },
    )
    .await?;
    drop(conn);
    if !replayed {
        if !config.locked {
            repo::billing::lock_settings(&state.db, owner.project_id).await?;
        }
        crate::billing::touch_open(state, owner.workspace_id).await;
    }
    Ok((
        Checkout {
            checkout_url: checkout_url(state, &tenant.slug, row.id).await?,
            expires_at: row.expires_at,
            payment: Payment::from(&row),
        },
        replayed,
    ))
}

// ------------------------------------------------------------------- page

/// A method the payer can choose, with the banks or wallets it offers.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MethodOption {
    pub method: Method,
    pub channels: Vec<&'static str>,
}

/// What the checkout page shows.
pub struct Page {
    pub payment: PaymentRow,
    /// While no method is chosen: what the connections in effect serve.
    pub options: Vec<MethodOption>,
    pub project_name: String,
    pub token: String,
}

fn channels(provider: &str, method: Method) -> Vec<&'static str> {
    match (provider, method) {
        ("midtrans", Method::VirtualAccount) => provider::midtrans::BANKS.to_vec(),
        ("xendit", Method::VirtualAccount) => provider::xendit::BANKS.to_vec(),
        ("midtrans", Method::Ewallet) => vec!["gopay"],
        ("xendit", Method::Ewallet) => provider::xendit::WALLETS.to_vec(),
        _ => Vec::new(),
    }
}

fn options(rows: &[ConnectionRow], mode: Mode) -> Vec<MethodOption> {
    Method::ALL
        .iter()
        .filter_map(|method| {
            connections::serving(rows, mode, *method)
                .map(|row| MethodOption { method: *method, channels: channels(&row.provider, *method) })
        })
        .collect()
}

/// The payment a checkout token names on this workspace host.
pub async fn payment_of(state: &AppState, tenant: &Tenant, purpose: Purpose, token: &str) -> AppResult<PaymentRow> {
    ensure_ready(state)?;
    let id = links::open(&links::key(state).await?, purpose, token).ok_or_else(AppError::not_found)?;
    let mut conn = connect(state, tenant.workspace_id).await?;
    payments::get(&mut conn, id).await?.ok_or_else(AppError::not_found)
}

pub async fn page(state: &AppState, tenant: &Tenant, token: &str) -> AppResult<Page> {
    let payment = payment_of(state, tenant, Purpose::Checkout, token).await?;
    let project = repo::projects::get(&state.db, payment.project_id).await?.ok_or_else(AppError::not_found)?;
    let options = if payment.status == PaymentStatus::Pending && payment.method.is_none() {
        let rows = connections::in_effect(state, tenant.workspace_id, payment.project_id).await?;
        options(&rows, payment.mode)
    } else {
        Vec::new()
    };
    let project_name = seller_name(state, &payment, project.name).await?;
    Ok(Page { payment, options, project_name, token: token.to_owned() })
}

/// What the page's poll answers.
#[derive(Debug, Serialize)]
pub struct Status {
    pub status: PaymentStatus,
    /// Where the page goes once paid.
    pub redirect: Option<String>,
}

pub async fn status(state: &AppState, tenant: &Tenant, token: &str) -> AppResult<Status> {
    let payment = payment_of(state, tenant, Purpose::Checkout, token).await?;
    let redirect = match payment.status {
        PaymentStatus::Paid => payment.success_url,
        _ => None,
    };
    Ok(Status { status: payment.status, redirect })
}

/// Distinct random unique codes to try (1–999).
/// Candidate unique codes, in minor units added to the amount: up to 999 (Rupiah), or up to
/// 99 cents where the minor unit is a cent (USD), so the transfer stays near its price.
fn unique_codes(count: usize, currency: &str) -> AppResult<Vec<i32>> {
    let max: u16 = if currency == "IDR" { 999 } else { 99 };
    let mut codes = Vec::with_capacity(count);
    for _ in 0..count * 4 {
        let bytes = crate::crypto::random_array::<2>()?;
        let code = i32::from(u16::from_be_bytes(bytes) % max) + 1;
        if !codes.contains(&code) {
            codes.push(code);
        }
        if codes.len() == count {
            break;
        }
    }
    Ok(codes)
}

/// The payer chose `method` (and a bank or wallet). Opens the provider
/// transaction, or gives a manual transfer its unique code. The first
/// choice stands: a second request answers the payment as it is.
///
/// `Err` with `ErrorCode::Conflict` carries the provider's refusal, to
/// show on the page.
pub async fn choose(
    state: &AppState,
    tenant: &Tenant,
    token: &str,
    method: Method,
    channel: Option<&str>,
) -> AppResult<PaymentRow> {
    let payment = payment_of(state, tenant, Purpose::Checkout, token).await?;
    if is_unstored(&payment) {
        // Chosen, but the provider's transaction is not stored yet (being
        // written, or found later by reconciliation): a temporary problem.
        return Err(AppError::database_unavailable());
    }
    if payment.status != PaymentStatus::Pending || payment.method.is_some() {
        return Ok(payment);
    }
    let rows = connections::in_effect(state, tenant.workspace_id, payment.project_id).await?;
    let connection =
        connections::serving(&rows, payment.mode, method).ok_or_else(AppError::no_payment_connection)?.clone();
    let kind =
        ProviderKind::parse(&connection.provider).ok_or_else(|| AppError::internal("unknown payment provider"))?;
    // Midtrans and Xendit charge Rupiah only (platform-billing.md "Currencies").
    if payment.currency != "IDR" && matches!(kind, ProviderKind::Midtrans | ProviderKind::Xendit) {
        return Err(AppError::no_payment_connection());
    }
    let claimed = {
        let mut conn = connect(state, tenant.workspace_id).await?;
        match payments::claim_method(&mut conn, payment.id, method, kind, connection.id).await? {
            Some(row) => row,
            // Chosen by another request, or expired meanwhile.
            None => return payments::get(&mut conn, payment.id).await?.ok_or_else(AppError::not_found),
        }
    };
    let Some(adapter) = provider::provider(kind) else {
        let instructions = Instructions {
            bank: connection.bank_name.clone(),
            account_number: connection.bank_account_number.clone(),
            account_holder: connection.bank_account_holder.clone(),
            ..Default::default()
        };
        let codes = unique_codes(12, &payment.currency)?;
        let mut conn = connect(state, tenant.workspace_id).await?;
        return match payments::set_unique_code(&mut conn, claimed.id, &instructions, &codes).await? {
            Some(row) => {
                drop(conn);
                // A platform payment now waits for the transfer (operator notifications).
                crate::platform::notify::payment(state, &row, crate::platform::notify::PaymentEvent::Pending).await;
                Ok(row)
            }
            None => {
                payments::release_method(&mut conn, claimed.id).await?;
                Err(AppError::conflict(
                    ErrorCode::Conflict,
                    "Too many transfers of this amount are waiting; try again in a moment.",
                ))
            }
        };
    };
    // The provider is called without holding a database connection.
    let credentials = connections::credentials(state, &connection)?;
    let ctx = Ctx { state, mode: claimed.mode, credentials: &credentials };
    let back = checkout_url(state, &tenant.slug, claimed.id).await?;
    let now = OffsetDateTime::now_utc();
    let opened = adapter
        .create(
            &ctx,
            &NewTransaction {
                reference: &claimed.reference,
                amount: claimed.amount,
                currency: &claimed.currency,
                method,
                channel,
                description: &claimed.product_name,
                expires_at: claimed.expires_at,
                return_url: &back,
                now,
            },
        )
        .await;
    let err = match opened {
        Ok(transaction) => return store_transaction(state, tenant.workspace_id, claimed.id, transaction).await,
        Err(err) => err,
    };
    let mut conn = connect(state, tenant.workspace_id).await?;
    payments::release_method(&mut conn, claimed.id).await?;
    let line = format!("{}: {}", connection.provider, err.message());
    payments::note(&mut conn, claimed.id, "checkout", "pending", &line).await?;
    drop(conn);
    Err(provider_failure(state, &connection, err).await)
}

/// A provider payment whose transaction was opened (or is being opened)
/// but whose `provider_ref` is not stored.
pub fn is_unstored(payment: &PaymentRow) -> bool {
    payment.status == PaymentStatus::Pending
        && payment.method.is_some()
        && payment.provider_ref.is_none()
        && payment.unique_code.is_none()
        && payment.provider.is_some_and(|kind| provider::provider(kind).is_some())
}

/// A payment that [`is_unstored`] (claimed over 2 min ago), as
/// reconciliation finds it.
#[derive(Debug, Deserialize)]
pub struct Unstored {
    #[serde(flatten)]
    pub payment: PaymentRow,
    /// Claimed over 15 min ago: no writer of this choice is left.
    pub abandoned: bool,
}

/// Reconciliation of a payment whose `provider_ref` was not stored: finds
/// the transaction at the provider by our reference and stores it, then
/// looks it up as usual. A provider with no transaction for it lets the
/// payment expire, or gives the choice back once no writer is left; a
/// provider that cannot be asked changes nothing (billing.md "Reconciliation").
pub async fn recover_unstored(
    state: &AppState,
    workspace_id: Uuid,
    slug: &str,
    connection: &ConnectionRow,
    unstored: &Unstored,
) -> AppResult<()> {
    let payment = &unstored.payment;
    let Some(adapter) = ProviderKind::parse(&connection.provider).and_then(provider::provider) else {
        return Ok(());
    };
    let credentials = connections::credentials(state, connection)?;
    let ctx = Ctx { state, mode: payment.mode, credentials: &credentials };
    let wanted = provider::Wanted {
        reference: &payment.reference,
        amount: payment.amount,
        currency: &payment.currency,
        not_before: payment.created_at,
        method: payment.method,
    };
    let found = match adapter.find(&ctx, &wanted).await {
        Ok(found) => found,
        Err(err) => return Err(provider_failure(state, connection, err).await),
    };
    let mut conn = connect(state, workspace_id).await?;
    match found {
        Some(provider::Found { provider_ref, instructions }) => {
            let stored = payments::set_transaction(&mut conn, payment.id, &provider_ref, &instructions).await?;
            let Some(row) = stored else { return Ok(()) };
            let line = format!("{}: transaction {provider_ref} found by reference", connection.provider);
            payments::note(&mut conn, payment.id, "reconciliation", "pending", &line).await?;
            drop(conn);
            sync(state, workspace_id, slug, connection, &row, "reconciliation").await?;
        }
        None if payment.expires_at <= OffsetDateTime::now_utc() => {
            let mut cause = Cause::new("reconciliation");
            cause.detail = Some("not paid in time");
            payments::close(&mut conn, payment.id, PaymentStatus::Expired, &cause).await?;
        }
        None if unstored.abandoned => {
            payments::release_method(&mut conn, payment.id).await?;
            let line =
                format!("{}: no transaction for this reference; the method can be chosen again", connection.provider);
            payments::note(&mut conn, payment.id, "reconciliation", "pending", &line).await?;
        }
        None => {}
    }
    Ok(())
}

/// Waits before each try of the transaction write in the request (≈ 8 s
/// in all); then a writer in the background tries every 5 s for 10 min.
const STORE_DELAYS_MS: [u64; 5] = [0, 250, 750, 2_000, 5_000];
const STORE_BACKGROUND: std::time::Duration = std::time::Duration::from_secs(600);

/// The provider opened a transaction: its id must not be lost, or the
/// payment could never match the provider's notification (billing.md
/// "Checkout"). The write is idempotent (only while `provider_ref` is
/// unset), so retrying it is safe.
async fn store_transaction(
    state: &AppState,
    workspace_id: Uuid,
    id: Uuid,
    transaction: Transaction,
) -> AppResult<PaymentRow> {
    let mut last = None;
    for delay in STORE_DELAYS_MS {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        match write_transaction(state, workspace_id, id, &transaction).await {
            Ok(row) => return Ok(row),
            Err(err) => last = Some(err),
        }
    }
    tracing::warn!(payment = %id, error = ?last, "provider transaction not stored yet; writing it in the background");
    let state = state.clone();
    tokio::spawn(async move {
        let until = tokio::time::Instant::now() + STORE_BACKGROUND;
        while tokio::time::Instant::now() < until {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            match write_transaction(&state, workspace_id, id, &transaction).await {
                Ok(_) => return,
                Err(err) => tracing::debug!(payment = %id, error = %err, "provider transaction write failed"),
            }
        }
        tracing::error!(payment = %id, "provider transaction not stored for 10 min; reconciliation finds it by reference");
    });
    // Not a refusal: the payer's browser retries.
    Err(AppError::database_unavailable())
}

async fn write_transaction(
    state: &AppState,
    workspace_id: Uuid,
    id: Uuid,
    transaction: &Transaction,
) -> AppResult<PaymentRow> {
    if state.billing.take_write_failure() {
        return Err(AppError::database_unavailable());
    }
    let mut conn = connect(state, workspace_id).await?;
    match payments::set_transaction(&mut conn, id, &transaction.provider_ref, &transaction.instructions).await? {
        Some(row) => Ok(row),
        None => payments::get(&mut conn, id).await?.ok_or_else(AppError::not_found),
    }
}

/// Records what a failed provider call says about the connection and
/// turns it into the answer for the caller.
async fn provider_failure(state: &AppState, connection: &ConnectionRow, err: ProviderError) -> AppError {
    match err {
        ProviderError::Auth(message) => {
            if let Err(db) =
                repo::billing::set_connection_status(&state.db, connection.id, "error", Some(&message)).await
            {
                tracing::warn!(error = %db, "could not record the connection's status");
            }
            AppError::conflict(ErrorCode::Conflict, "The payment provider refused the seller's credentials.")
        }
        ProviderError::Rejected(message) => {
            AppError::conflict(ErrorCode::Conflict, format!("The payment provider refused: {message}"))
        }
        ProviderError::Unavailable(message) => {
            tracing::warn!(connection = %connection.id, provider = %connection.provider, %message, "provider call failed");
            AppError::database_unavailable().with_detail("The payment provider did not answer; try again.")
        }
    }
}

// --------------------------------------------------------- provider truth

/// A test payment's mail says first that it is one (billing.md "Test
/// payments have series of their own").
fn test_first(payment: &PaymentRow) -> (&'static str, &'static str) {
    if payment.mode == Mode::Test { ("[Test] ", "This is a test: no money was paid.\n\n") } else { ("", "") }
}

fn receipt_mail(payment: &PaymentRow, project_name: &str, link: &str) -> (String, String) {
    let (tag, first) = test_first(payment);
    let subject = format!("{tag}Receipt for {} ({})", payment.product_name, payment.reference);
    let body = format!(
        "{first}Thank you. Your payment to {project_name} was received.\n\n\
         Item: {}\nAmount: {}\nReference: {}\n\nYour receipt: {link}\n",
        payment.product_name,
        crate::billing::pages::money(&payment.currency, payment.amount),
        payment.reference
    );
    (subject, body)
}

fn analytics_props(p: &PaymentRow) -> serde_json::Map<String, Value> {
    let mut props = serde_json::Map::new();
    props.insert("product".into(), Value::String(p.product_key.clone()));
    props.insert("kind".into(), Value::String(p.kind.as_str().into()));
    if let Some(method) = p.method {
        props.insert("method".into(), Value::String(method.as_str().into()));
    }
    props
}

/// One billing event in the payment's environment, by its end user when billing knows one.
async fn send_event(
    state: &AppState,
    p: &PaymentRow,
    name: &'static str,
    revenue: i64,
    props: serde_json::Map<String, Value>,
) {
    let event = crate::analytics::server::ServerEvent {
        environment_id: p.environment_id,
        name,
        source: "server",
        user_id: p.user_id.map(|u| u.to_string()),
        revenue_minor: Some(revenue),
        currency: Some(p.currency.clone()),
        props,
        ..Default::default()
    };
    crate::analytics::server::send(state, event).await;
}

/// Whether `payment` pays for a workspace's plan (platform billing) rather than a project's
/// own product: its seller is then the platform, and its invoice mail replaces the receipt.
pub(crate) async fn is_platform(state: &AppState, payment: &PaymentRow) -> AppResult<bool> {
    if !state.config.platform.enabled {
        return Ok(false);
    }
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_payments WHERE payment_id = $1)")
        .bind(payment.id)
        .fetch_one(&state.db)
        .await?)
}

/// Who the payer sees as the seller: the platform's legal name (`PLATFORM_LEGAL_NAME`) for a
/// platform payment, never the billing project's own name; the project's name otherwise.
pub(crate) async fn seller_name(state: &AppState, payment: &PaymentRow, project_name: String) -> AppResult<String> {
    if is_platform(state, payment).await? {
        return Ok(state.config.platform.seller.name.clone());
    }
    Ok(project_name)
}

/// Marks `payment` paid with everything that follows (receipt email
/// included). `None`: it was paid already.
pub async fn settle(
    state: &AppState,
    workspace_id: Uuid,
    slug: &str,
    payment: &PaymentRow,
    cause: &Cause<'_>,
) -> AppResult<Option<PaymentRow>> {
    let project_name = repo::projects::get(&state.db, payment.project_id).await?.map(|p| p.name).unwrap_or_default();
    let link = receipt_url(state, slug, payment.id).await?;
    let (subject, body) = receipt_mail(payment, &project_name, &link);
    // A platform payment's invoice mail (platform::invoices) is its receipt: one mail, not two.
    let platform = is_platform(state, payment).await?;
    let mail = if platform { None } else { Some(Mail { subject: &subject, body: &body }) };
    let money =
        repo::billing::money_of_payment(&state.db, payment.project_id, payment.environment_id, payment.mode).await?;
    let mut conn = connect(state, workspace_id).await?;
    let paid = payments::settle(&mut conn, payment.id, cause, mail.as_ref(), money).await?;
    drop(conn);
    if paid.is_some() {
        crate::billing::jobs::relay_soon(state, workspace_id);
    }
    if paid.as_ref().is_some_and(|p| p.kind == ProductKind::Subscription) {
        crate::billing::touch_subscriptions(state, workspace_id).await;
    }
    if paid.as_ref().is_some_and(|p| p.kind == ProductKind::TopUp) {
        crate::billing::touch_entries(state, workspace_id).await;
    }
    // Analytics v2 (insights.md "Payments become events"): a platform payment is the
    // platform's own `purchase`, sent when it is applied.
    if let Some(p) = paid.as_ref().filter(|p| !platform && p.mode == Mode::Live) {
        let renewal = p.metadata.get("renewal_of").is_some();
        let name = match p.kind {
            ProductKind::Subscription if !renewal => "subscription_started",
            _ => "purchase",
        };
        let mut props = analytics_props(p);
        if renewal {
            props.insert("renewal".into(), Value::Bool(true));
        }
        send_event(state, p, name, p.amount, props).await;
    }
    Ok(paid)
}

/// Records a refund up to `total` with its credit-note email.
pub async fn refund(
    state: &AppState,
    workspace_id: Uuid,
    slug: &str,
    payment: &PaymentRow,
    total: i64,
    cause: &Cause<'_>,
    request_key: Option<&str>,
) -> AppResult<Option<payments::Refunded>> {
    let link = receipt_url(state, slug, payment.id).await?;
    let (tag, first) = test_first(payment);
    let subject = format!("{tag}Refund for {} ({})", payment.product_name, payment.reference);
    let body = format!(
        "{first}A refund was recorded for your payment {}.\n\nRefunded in total: {}\n\nReceipt and credit note: {link}\n",
        payment.reference,
        crate::billing::pages::money(&payment.currency, total.min(payment.amount))
    );
    let mut conn = connect(state, workspace_id).await?;
    let mail = Mail { subject: &subject, body: &body };
    let money =
        repo::billing::money_of_payment(&state.db, payment.project_id, payment.environment_id, payment.mode).await?;
    let done = payments::refund(&mut conn, payment.id, total, cause, request_key, Some(&mail), money).await?;
    drop(conn);
    if done.is_some() {
        crate::billing::jobs::relay_soon(state, workspace_id);
    }
    if done.as_ref().is_some_and(|r| r.clawed_back > 0) {
        crate::billing::touch_entries(state, workspace_id).await;
    }
    if let Some(r) = done.as_ref().filter(|r| r.payment.mode == Mode::Live && r.amount > 0)
        && !is_platform(state, &r.payment).await?
    {
        send_event(state, &r.payment, "refund", -r.amount, analytics_props(&r.payment)).await;
    }
    Ok(done)
}

/// Why the provider's record of a paid transaction is not `payment`, if
/// it is not.
fn mismatch(payment: &PaymentRow, remote: &RemoteState) -> Option<String> {
    differs(payment.amount, &payment.currency, &payment.reference, remote)
}

/// Why the provider's record is not this payment (amount, currency and reference must all
/// match), or `None`. A record without a currency is taken as Rupiah, the only currency of the
/// providers that leave it out: for any other payment it is a mismatch.
fn differs(amount: i64, currency: &str, reference: &str, remote: &RemoteState) -> Option<String> {
    match remote.amount {
        None => return Some(format!("the provider reports no amount paid, the payment is {amount}")),
        Some(paid) if paid != amount => {
            return Some(format!("the provider reports {paid} paid, the payment is {amount}"));
        }
        Some(_) => {}
    }
    match remote.currency.as_deref() {
        Some(theirs) if !theirs.eq_ignore_ascii_case(currency) => {
            return Some(format!("the provider reports currency {theirs}, the payment is {currency}"));
        }
        None if !currency.eq_ignore_ascii_case("IDR") => {
            return Some(format!("the provider reports no currency, the payment is {currency}"));
        }
        _ => {}
    }
    if let Some(theirs) = remote.reference.as_deref().filter(|r| *r != reference) {
        return Some(format!("the provider's transaction is for {theirs}, the payment is {reference}"));
    }
    None
}

/// Applies what the provider says about `payment` (the only way a provider
/// payment changes status).
async fn apply(
    state: &AppState,
    workspace_id: Uuid,
    slug: &str,
    payment: &PaymentRow,
    remote: &RemoteState,
    source: &str,
) -> AppResult<()> {
    let mut cause = Cause::new(source);
    cause.payment_ref = remote.payment_ref.as_deref();
    let was_paid =
        matches!(payment.status, PaymentStatus::Paid | PaymentStatus::PartiallyRefunded | PaymentStatus::Refunded);
    match remote.status {
        RemoteStatus::Paid => {
            let mut current = payment.clone();
            if !was_paid {
                // Paid only on the provider's own record of this payment:
                // our exact amount, and our currency and reference where
                // the record has them (billing.md). A missing amount is a
                // mismatch, not a pass.
                if let Some(mismatch) = mismatch(payment, remote) {
                    let line = format!("{mismatch}: not marked paid");
                    tracing::error!(payment = %payment.id, "{line}");
                    let mut conn = connect(state, workspace_id).await?;
                    payments::note(&mut conn, payment.id, source, payment.status.as_str(), &line).await?;
                    return Ok(());
                }
                if let Some(paid) = settle(state, workspace_id, slug, payment, &cause).await? {
                    current = paid;
                }
            }
            if remote.refunded > current.refunded_amount {
                refund(state, workspace_id, slug, &current, remote.refunded, &cause, None).await?;
            }
        }
        RemoteStatus::Failed | RemoteStatus::Expired if payment.status.is_open() => {
            let status =
                if remote.status == RemoteStatus::Failed { PaymentStatus::Failed } else { PaymentStatus::Expired };
            let mut conn = connect(state, workspace_id).await?;
            payments::close(&mut conn, payment.id, status, &cause).await?;
        }
        RemoteStatus::Pending if payment.status.is_open() && payment.expires_at <= OffsetDateTime::now_utc() => {
            let mut conn = connect(state, workspace_id).await?;
            cause.detail = Some("not paid in time");
            payments::close(&mut conn, payment.id, PaymentStatus::Expired, &cause).await?;
        }
        _ => {}
    }
    Ok(())
}

/// Asks the provider about `payment` and applies the answer; what the
/// provider said (`None`: nothing to ask).
pub async fn sync(
    state: &AppState,
    workspace_id: Uuid,
    slug: &str,
    connection: &ConnectionRow,
    payment: &PaymentRow,
    source: &str,
) -> AppResult<Option<RemoteStatus>> {
    let kind = ProviderKind::parse(&connection.provider);
    let (Some(adapter), Some(provider_ref)) = (kind.and_then(provider::provider), payment.provider_ref.as_deref())
    else {
        return Ok(None);
    };
    let credentials = connections::credentials(state, connection)?;
    let ctx = Ctx { state, mode: payment.mode, credentials: &credentials };
    let remote = match adapter.lookup(&ctx, &payment.reference, provider_ref).await {
        Ok(remote) => remote,
        Err(err) => return Err(provider_failure(state, connection, err).await),
    };
    if connection.status != "connected" {
        repo::billing::set_connection_status(&state.db, connection.id, "connected", None).await?;
    }
    apply(state, workspace_id, slug, payment, &remote, source).await?;
    let mut conn = connect(state, workspace_id).await?;
    payments::checked(&mut conn, payment.id, remote.payment_ref.as_deref()).await?;
    Ok(Some(remote.status))
}

/// What a notification did (the HTTP answer is `200` for all but
/// `Unavailable`, so a provider retries only what can succeed later).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notified {
    Applied,
    /// Bad signature, unknown connection or reference, a replay.
    Ignored(&'static str),
}

/// The enabled payment connection `connection_id` of the workspace, from a
/// cache of 60 s: a notification's body is read only for a known one.
pub async fn known_connection(
    state: &AppState,
    tenant: &Tenant,
    connection_id: Uuid,
) -> AppResult<Option<Arc<repo::billing::ConnectionRow>>> {
    ensure_ready(state)?;
    let found = match state.billing.connections.get(&connection_id) {
        Some(cached) => cached,
        None => {
            let epoch = state.billing.connections.epoch();
            let row =
                repo::billing::connection(&state.db, connection_id).await?.filter(|row| row.enabled).map(Arc::new);
            state.billing.connections.insert_if_epoch(epoch, connection_id, row.clone());
            if row.is_some() {
                let valid = &state.billing.valid_connections;
                valid.insert_if_epoch(valid.epoch(), connection_id, ());
            }
            row
        }
    };
    Ok(found.filter(|row| row.workspace_id == tenant.workspace_id))
}

/// `POST /webhooks/{connection_id}` of a known connection
/// ([`known_connection`]): checks the signature, finds the payment, and
/// looks its status up at the provider.
pub async fn notify(
    state: &AppState,
    tenant: &Tenant,
    cached: Arc<repo::billing::ConnectionRow>,
    headers: &http::HeaderMap,
    body: &[u8],
) -> AppResult<Notified> {
    let mut connection = cached;
    let mut reread = false;
    let notification = loop {
        let Some(adapter) = ProviderKind::parse(&connection.provider).and_then(provider::provider) else {
            return Ok(Notified::Ignored("no notifications for this provider"));
        };
        let credentials = connections::credentials(state, &connection)?;
        match adapter.verify(&credentials, headers, body, OffsetDateTime::now_utc()) {
            Ok(notification) => break notification,
            Err(NotificationError::Malformed) => return Ok(Notified::Ignored("malformed")),
            Err(NotificationError::Unverified) if reread || state.billing.reread.get(&connection.id).is_some() => {
                return Ok(Notified::Ignored("signature"));
            }
            // The cached row may be older than new credentials (changed on
            // another replica): read it once more, and check again if it changed.
            Err(NotificationError::Unverified) => {
                reread = true;
                let rereads = &state.billing.reread;
                rereads.insert_if_epoch(rereads.epoch(), connection.id, ());
                let epoch = state.billing.connections.epoch();
                let fresh = repo::billing::connection(&state.db, connection.id).await?.filter(|row| row.enabled);
                let fresh = fresh.filter(|row| row.workspace_id == tenant.workspace_id).map(Arc::new);
                state.billing.connections.insert_if_epoch(epoch, connection.id, fresh.clone());
                match fresh {
                    Some(row) if row.updated_at != connection.updated_at => connection = row,
                    _ => return Ok(Notified::Ignored("signature")),
                }
            }
        }
    };
    if let Some(rate) = &state.billing.notify_rate {
        rate.check(&connection.id)?;
    }
    let mut conn = connect(state, tenant.workspace_id).await?;
    let payment = match &notification.target {
        Target::Reference(reference) => payments::by_reference(&mut conn, reference).await?,
        Target::ProviderRef(provider_ref) => payments::by_provider_ref(&mut conn, connection.id, provider_ref).await?,
        Target::PaymentRef(payment_ref) => payments::by_payment_ref(&mut conn, connection.id, payment_ref).await?,
        Target::None => None,
    };
    // Ours, and opened through this connection (its key signed the notice).
    let Some(payment) = payment.filter(|p| p.connection_id == Some(connection.id)) else {
        payments::remember_event(&mut conn, connection.id, &notification.event_key, None).await?;
        return Ok(Notified::Ignored("unknown reference"));
    };
    if payments::seen_event(&mut conn, connection.id, &notification.event_key).await? {
        return Ok(Notified::Ignored("replay"));
    }
    drop(conn);
    let said = sync(state, tenant.workspace_id, &tenant.slug, &connection, &payment, "notification").await?;
    // Stored after it was applied (a failed attempt is retried by the
    // provider), and only once the provider's own answer is final: a
    // notification that runs ahead of the provider, or lies, must not make
    // the true one that follows look like a replay.
    if said.is_some_and(|status| status != RemoteStatus::Pending) {
        let mut conn = connect(state, tenant.workspace_id).await?;
        payments::remember_event(&mut conn, connection.id, &notification.event_key, Some(payment.id)).await?;
    }
    Ok(Notified::Applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(mode: &str) -> ConnectionRow {
        ConnectionRow {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            project_id: None,
            provider: "midtrans".to_owned(),
            mode: mode.to_owned(),
            methods: vec!["qris".to_owned(), "virtual_account".to_owned()],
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
    fn a_receipt_shows_the_amount_in_its_currency() {
        let row = |currency: &str, amount: i64| -> PaymentRow {
            serde_json::from_value(serde_json::json!({
                "id": Uuid::nil(), "project_id": Uuid::nil(), "environment_id": Uuid::nil(),
                "reference": "OXA-1", "status": "paid", "mode": "live", "amount": amount,
                "unique_code": null, "refunded_amount": 0, "currency": currency, "method": null,
                "provider": null, "connection_id": null, "provider_ref": null,
                "provider_payment_ref": null, "instructions": null, "product_id": Uuid::nil(),
                "product_key": "pro", "product_name": "Pro", "kind": "one_time", "price_version": 1,
                "user_id": null, "customer_email": null, "customer_name": null, "success_url": null,
                "cancel_url": null, "receipt_number": null, "review": null, "request_hash": null,
                "created_at": "2026-12-15T00:00:00Z", "expires_at": "2026-12-16T00:00:00Z",
            }))
            .unwrap()
        };
        let (_, usd) = receipt_mail(&row("USD", 2_000), "Shop", "https://x/r");
        assert!(usd.contains("Amount: US$ 20.00\n"), "{usd}");
        let (_, idr) = receipt_mail(&row("IDR", 60_037), "Shop", "https://x/r");
        assert!(idr.contains("Amount: Rp 60.037\n"), "{idr}");
        assert!(!usd.contains("test") && !idr.contains("test"), "{usd}");
        let mut test = row("IDR", 60_037);
        test.mode = Mode::Test;
        let (subject, body) = receipt_mail(&test, "Shop", "https://x/r");
        assert!(subject.starts_with("[Test] ") && body.starts_with("This is a test: no money was paid."), "{body}");
    }

    #[test]
    fn a_record_without_a_currency_only_matches_a_rupiah_payment() {
        let remote = |currency: Option<&str>| RemoteState {
            status: RemoteStatus::Paid,
            amount: Some(2_000),
            refunded: 0,
            payment_ref: None,
            currency: currency.map(str::to_owned),
            reference: Some("ACME-000001".to_owned()),
        };
        // US$20.00 is 2 000 cents: a Rp2.000 record must never settle it.
        assert!(differs(2_000, "USD", "ACME-000001", &remote(None)).is_some_and(|m| m.contains("no currency")));
        assert!(differs(2_000, "USD", "ACME-000001", &remote(Some("IDR"))).is_some());
        assert_eq!(differs(2_000, "USD", "ACME-000001", &remote(Some("usd"))), None);
        assert_eq!(differs(2_000, "IDR", "ACME-000001", &remote(None)), None);
        assert!(differs(2_000, "IDR", "ACME-000002", &remote(None)).is_some());
        assert!(differs(2_001, "IDR", "ACME-000001", &remote(None)).is_some());
    }

    #[test]
    fn the_environment_decides_the_mode() {
        let (test, live) = ([connection("test")], [connection("live")]);
        let both = [connection("test"), connection("live")];
        assert_eq!(mode_for("production", false, &both), Some(Mode::Live));
        assert_eq!(mode_for("production", false, &test), None);
        assert_eq!(mode_for("production", true, &test), Some(Mode::Test));
        assert_eq!(mode_for("production", true, &both), Some(Mode::Live));
        assert_eq!(mode_for("preview", false, &both), Some(Mode::Test));
        assert_eq!(mode_for("preview", true, &live), None);
        assert_eq!(mode_for("production", true, &[]), None);
    }

    #[test]
    fn options_follow_the_connections() {
        let rows = [connection("test")];
        let found = options(&rows, Mode::Test);
        assert_eq!(found.len(), 2);
        assert_eq!(
            found[1],
            MethodOption { method: Method::VirtualAccount, channels: vec!["bca", "bni", "bri", "permata"] }
        );
        assert!(options(&rows, Mode::Live).is_empty());
    }

    #[test]
    fn urls_emails_and_codes() {
        let mut errors = Vec::new();
        assert!(return_url("u", Some("https://app.example.com/done?x=1".into()), &mut errors).is_some());
        assert!(return_url("u", Some("http://localhost:3000/done".into()), &mut errors).is_some());
        assert!(return_url("u", None, &mut errors).is_none());
        assert!(errors.is_empty());
        for bad in ["http://app.example.com/", "javascript:alert(1)", "https://u:p@example.com/", "/relative"] {
            return_url("u", Some(bad.into()), &mut errors);
        }
        assert_eq!(errors.len(), 4);
        assert!(
            is_email("a@example.com") && !is_email("a@b") && !is_email("@example.com") && !is_email("a b@example.com")
        );
        let codes = unique_codes(12, "IDR").unwrap_or_default();
        assert_eq!(codes.len(), 12);
        assert!(codes.iter().all(|c| (1..=999).contains(c)));
        let cents = unique_codes(12, "USD").unwrap_or_default();
        assert!(cents.len() == 12 && cents.iter().all(|c| (1..=99).contains(c)), "{cents:?}");
    }
}
