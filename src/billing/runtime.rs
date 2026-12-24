//! Billing on the workspace host (the auth runtime's listener): the server
//! API for project backends (secret key), provider notifications, and the
//! payer's pages. Mounted by [`crate::enduser::runtime::router`], behind its
//! tenant lookup: every handler here knows the workspace from the `Host`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, FromRequestParts, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, REFRESH};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::ledger::{self, Entry, Origin, Post};
use crate::billing::links::{self, Purpose};
use crate::billing::model::{Direction, Method, PaymentStatus};
use crate::billing::pages::{self, CheckoutView};
use crate::billing::payments::{self, Filter, Payment};
use crate::billing::{access, connect, ensure_ledger, ensure_ready};
use crate::crypto::{looks_like_secret_key, sha256};
use crate::enduser::Tenant;
use crate::enduser::runtime::Unread;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::http::IDEMPOTENCY_KEY;
use crate::http::extract::ApiJson;
use crate::repo;
use crate::repo::enduser::SecretKeyOwner;
use crate::service::billing::checkout::{self, CheckoutRequest, Notified};
use crate::service::billing::{admin, settings};
use crate::service::ledgers::{self as ledgers_service, MoveRequest};
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

/// A proof of transfer: 5 MiB, plus what the form adds around it.
const PROOF_MAX: usize = 5 * 1024 * 1024;
const PROOF_BODY_MAX: usize = PROOF_MAX + 16 * 1024;
/// Provider notifications (billing.md "Limits").
const NOTIFICATION_MAX: usize = 256 * 1024;
/// A proof is whole within this (auth.md "Limits"); other bodies within 30 s.
const PROOF_DEADLINE: std::time::Duration = std::time::Duration::from_secs(300);

pub fn routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/v1/checkouts", post(create_checkout))
        .route("/v1/payments", get(list_payments))
        .route("/v1/payments/{payment_id}", get(get_payment))
        .route("/v1/users/{user_id}/entitlements", get(user_entitlements))
        .route("/v1/users/{user_id}/subscriptions", get(user_subscriptions))
        .route("/v1/users/{user_id}/balances", get(user_balances))
        .route("/v1/ledgers/{ledger}/credit", post(ledger_credit))
        .route("/v1/ledgers/{ledger}/debit", post(ledger_debit))
        .route("/v1/ledgers/{ledger}/entries", get(ledger_entries))
        .route("/webhooks/{connection_id}", post(provider_notification))
        .route("/pay/{token}", get(pay_page))
        .route("/pay/{token}/method", post(pay_method))
        .route("/pay/{token}/status", get(pay_status))
        .route("/pay/{token}/qr", get(pay_qr))
        .route("/pay/{token}/proof", post(pay_proof))
        .route("/receipts/{token}", get(receipt_page))
        .route("/renew/{token}", get(renew_page).post(renew_submit))
        .layer(axum::middleware::from_fn(crate::http::inflight::shed_pool_timeouts))
        .layer(axum::middleware::from_fn_with_state(state.clone(), page_limit))
}

/// The pay and receipt pages, per client address (billing.md "Limits").
async fn page_limit(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    if !path.starts_with("/pay/") && !path.starts_with("/receipts/") && !path.starts_with("/renew/") {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let address = crate::enduser::limits::address_key(crate::http::extract::client_ip(&parts, &state));
    if let Err(err) = state.billing.page_rate.check(&address) {
        return err.into_response();
    }
    next.run(axum::extract::Request::from_parts(parts, body)).await
}

type Host = Extension<Arc<Tenant>>;

// ------------------------------------------------------------ secret keys

/// The environment the request's secret key belongs to: `401` unless the
/// key is valid and of this workspace. An extractor, so that it runs
/// before the body is looked at.
struct Key(Arc<SecretKeyOwner>);

impl FromRequestParts<AppState> for Key {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        ensure_ready(state)?;
        let tenant = parts.extensions.get::<Arc<Tenant>>().ok_or_else(AppError::not_found)?;
        let key = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|key| looks_like_secret_key(key))
            .ok_or_else(AppError::unauthenticated)?;
        let found = crate::enduser::api::key_owner(state, key).await?;
        found.filter(|owner| owner.workspace_id == tenant.workspace_id).map(Key).ok_or_else(AppError::unauthenticated)
    }
}

fn id(raw: &str) -> AppResult<Uuid> {
    Uuid::try_parse(raw).map_err(|_| AppError::not_found())
}

fn idempotency_key(headers: &HeaderMap) -> Option<&str> {
    headers.get(IDEMPOTENCY_KEY).map(|value| value.to_str().unwrap_or(""))
}

// ------------------------------------------------------------- server API

async fn create_checkout(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CheckoutRequest>,
) -> AppResult<Response> {
    let (created, replayed) = checkout::create(&state, &tenant, &owner, idempotency_key(&headers), req).await?;
    let status = if replayed { StatusCode::OK } else { StatusCode::CREATED };
    Ok((status, Json(created)).into_response())
}

#[derive(Debug, Default, Deserialize)]
struct PaymentsQuery {
    limit: Option<String>,
    cursor: Option<String>,
    user_id: Option<String>,
    status: Option<String>,
}

async fn list_payments(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Query(query): Query<PaymentsQuery>,
) -> AppResult<Json<Page<Payment>>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let user_id = match query.user_id.as_deref().filter(|u| !u.is_empty()) {
        None => None,
        Some(raw) => {
            let parsed = Uuid::try_parse(raw).ok();
            if parsed.is_none() {
                v.error("user_id", "invalid_format");
            }
            parsed
        }
    };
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
    v.finish()?;
    let mut conn = connect(&state, tenant.workspace_id).await?;
    let rows = payments::list(
        &mut conn,
        &Filter {
            project_id: Some(owner.project_id),
            environment_id: Some(owner.environment_id),
            status,
            user_id,
            search: None,
            before: page.before,
            limit: page.fetch_limit(),
            named_in: Some(owner.project_id),
        },
    )
    .await?;
    let data: Vec<Payment> = rows.iter().map(Payment::from).collect();
    Ok(Json(Page::from_rows(data, page, |p| p.id)))
}

async fn get_payment(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(payment_id): Path<String>,
) -> AppResult<Json<Payment>> {
    let mut conn = connect(&state, tenant.workspace_id).await?;
    let row = payments::get_of_project(&mut conn, id(&payment_id)?, owner.project_id)
        .await?
        .filter(|p| p.environment_id == owner.environment_id)
        .ok_or_else(AppError::not_found)?;
    Ok(Json(Payment::from(&row)))
}

async fn user_entitlements(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(user_id): Path<String>,
) -> AppResult<Response> {
    let mut conn = connect(&state, tenant.workspace_id).await?;
    let data = access::entitlements(&mut conn, owner.environment_id, id(&user_id)?, Some(owner.project_id)).await?;
    Ok(Json(json!({ "data": data })).into_response())
}

async fn user_subscriptions(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(user_id): Path<String>,
) -> AppResult<Response> {
    let filter = access::SubscriptionFilter {
        project_id: owner.project_id,
        environment_id: Some(owner.environment_id),
        status: None,
        user_id: Some(id(&user_id)?),
        before: None,
        limit: 100,
        named: true,
    };
    let rows = {
        let mut conn = connect(&state, tenant.workspace_id).await?;
        access::subscriptions(&mut conn, &filter).await?
    };
    let data = admin::subscription_views(&state, owner.project_id, rows).await?;
    Ok(Json(json!({ "data": data, "next_cursor": null })).into_response())
}

async fn user_balances(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(user_id): Path<String>,
) -> AppResult<Response> {
    ensure_ledger(&state)?;
    let money = crate::billing::money_of(&state, tenant.workspace_id, &owner).await?;
    let data =
        ledgers_service::balances_of_user(&state, tenant.workspace_id, id(&user_id)?, Some(owner.project_id), money)
            .await?;
    Ok(Json(json!({ "data": data })).into_response())
}

async fn ledger_move(
    state: AppState,
    tenant: Arc<Tenant>,
    owner: Arc<SecretKeyOwner>,
    headers: HeaderMap,
    name: String,
    direction: Direction,
    req: MoveRequest,
) -> AppResult<Json<Entry>> {
    ensure_ledger(&state)?;
    let money = crate::billing::money_of(&state, tenant.workspace_id, &owner).await?;
    if let Some(rate) = &state.billing.ledger_rate {
        rate.check(&owner.project_id)?;
    }
    let key = ledgers_service::idempotency_key(idempotency_key(&headers))?;
    let moved = ledgers_service::validate_move(req, Some(direction), false)?;
    let def = ledgers_service::definition(&state, tenant.workspace_id, &name).await?;
    if !def.in_scope_of(owner.project_id) {
        return Err(AppError::not_found());
    }
    // Value enters a workspace ledger through payments and admins, unless
    // the ledger says projects may add it.
    if direction == Direction::Credit && def.project_id.is_none() && def.credit_by != "projects" {
        return Err(AppError::forbidden().with_detail("Only payments and admins credit this ledger."));
    }
    let origin = Origin::Project(owner.project_id);
    let emit_move = money.is_real() && def.project_id.is_none();
    let mut conn = connect(&state, tenant.workspace_id).await?;
    let outcome = ledger::post(
        &mut conn,
        &Post {
            ledger: &def.name,
            user_id: moved.user_id,
            direction,
            amount: moved.amount,
            floor: Some(def.floor()),
            origin: &origin,
            idempotency_key: key,
            reason: &moved.reason,
            reference: moved.reference.as_deref(),
            payment_id: None,
            // Other projects hear about a shared ledger; a project's own
            // ledger has no one else to tell, and neither has a preview's
            // balance.
            emit: emit_move,
            named_in: Some(owner.project_id),
            money,
        },
    )
    .await?;
    drop(conn);
    let replayed = outcome.replayed();
    if !replayed {
        crate::billing::touch_entries(&state, tenant.workspace_id).await;
        if emit_move {
            crate::billing::jobs::relay_soon(&state, tenant.workspace_id);
        }
    }
    Ok(Json(Entry::from_row(outcome.into_row(), replayed, false)))
}

async fn ledger_credit(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(name): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MoveRequest>,
) -> AppResult<Json<Entry>> {
    ledger_move(state, tenant, owner, headers, name, Direction::Credit, req).await
}

async fn ledger_debit(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(name): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MoveRequest>,
) -> AppResult<Json<Entry>> {
    ledger_move(state, tenant, owner, headers, name, Direction::Debit, req).await
}

#[derive(Debug, Default, Deserialize)]
struct EntriesQuery {
    limit: Option<String>,
    cursor: Option<String>,
    user_id: Option<String>,
}

async fn ledger_entries(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Key(owner): Key,
    Path(name): Path<String>,
    Query(query): Query<EntriesQuery>,
) -> AppResult<Json<Page<Entry>>> {
    ensure_ledger(&state)?;
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let user_id = match query.user_id.as_deref().filter(|u| !u.is_empty()) {
        None => None,
        Some(raw) => {
            let parsed = Uuid::try_parse(raw).ok();
            if parsed.is_none() {
                v.error("user_id", "invalid_format");
            }
            parsed
        }
    };
    v.finish()?;
    let def = ledgers_service::definition(&state, tenant.workspace_id, &name).await?;
    if !def.in_scope_of(owner.project_id) {
        return Err(AppError::not_found());
    }
    let money = crate::billing::money_of(&state, tenant.workspace_id, &owner).await?;
    let mut conn = connect(&state, tenant.workspace_id).await?;
    let rows = ledger::entries_of_project(
        &mut conn,
        &def.name,
        owner.project_id,
        user_id,
        page.before,
        page.fetch_limit(),
        money,
    )
    .await?;
    let data: Vec<Entry> = rows.into_iter().map(|row| Entry::from_row(row, false, false)).collect();
    Ok(Json(Page::from_rows(data, page, |e| e.id)))
}

// ---------------------------------------------------------- notifications

/// `200` whatever the notification was worth (bad signatures and unknown
/// references included: nothing to learn, nothing to retry); `503` when
/// the Workspace DB or the provider's lookup is unavailable, so the
/// provider sends it again.
/// Looks first, reads later: the connection must be known before its body
/// is read. A made-up id counts against the address in a limiter of its own
/// (30 a minute, then `429` for a minute), never against the workspace; an
/// address over it still reaches the connections found valid in the last
/// 24 h, as a provider's notifications come from the address a stranger can
/// point at made-up ids too.
async fn provider_notification(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Extension(unread): Extension<Unread>,
    Path(connection_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let billing = &state.billing;
    let id = Uuid::try_parse(&connection_id).ok();
    let blocked = billing.made_up_blocked(unread.ip());
    if blocked && !id.is_some_and(|id| billing.valid_connections.get(&id).is_some()) {
        return AppError::rate_limited(60).into_response();
    }
    let known = match id {
        Some(id) => checkout::known_connection(&state, &tenant, id).await,
        None => Ok(None),
    };
    let connection = match known {
        Ok(Some(connection)) => connection,
        Ok(None) => {
            billing.made_up(unread.ip());
            tracing::info!(connection = %connection_id, "notification for an unknown connection ignored");
            return Json(json!({ "received": true })).into_response();
        }
        Err(err) if err.code() == ErrorCode::DatabaseNotReady => {
            return AppError::database_unavailable().into_response();
        }
        Err(err) => return err.into_response(),
    };
    let (body, _landed) = match unread.read(&state, body, NOTIFICATION_MAX, crate::http::bodies::DEADLINE).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    match checkout::notify(&state, &tenant, Arc::clone(&connection), &headers, &body).await {
        Ok(Notified::Applied) => Json(json!({ "received": true })).into_response(),
        Ok(Notified::Ignored(why)) => {
            tracing::info!(connection = %connection.id, reason = why, "provider notification ignored");
            Json(json!({ "received": true })).into_response()
        }
        // billing.md "Failures": while the billing schema is not there yet the
        // provider can only send the notice again, and a 409 reads as a
        // refusal to some providers: 503 with Retry-After.
        Err(err) if err.code() == ErrorCode::DatabaseNotReady => AppError::database_unavailable().into_response(),
        Err(err) => err.into_response(),
    }
}

// ------------------------------------------------------------------ pages

/// Nothing but this page's own style, images and forms.
fn page_csp() -> HeaderValue {
    static CSP: std::sync::OnceLock<HeaderValue> = std::sync::OnceLock::new();
    CSP.get_or_init(|| {
        let hash = data_encoding::BASE64.encode(&sha256(pages::STYLE.as_bytes()));
        let csp = format!(
            "default-src 'none'; style-src 'sha256-{hash}'; img-src 'self'; form-action 'self'; \
             base-uri 'none'; frame-ancestors 'none'"
        );
        HeaderValue::from_str(&csp).unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"))
    })
    .clone()
}

fn html(status: StatusCode, body: String, reload: bool) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(CONTENT_SECURITY_POLICY, page_csp());
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if reload {
        headers.insert(REFRESH, HeaderValue::from_static("5"));
    }
    response
}

/// Problems on a page are pages: a payer does not read JSON.
fn page_error(err: AppError) -> Response {
    let status = err.status();
    if status == StatusCode::NOT_FOUND { html(status, pages::not_found(), false) } else { err.into_response() }
}

async fn render(state: &AppState, tenant: &Tenant, token: &str, error: Option<&str>) -> AppResult<Response> {
    let page = checkout::page(state, tenant, token).await?;
    let options: Vec<(Method, Vec<&'static str>)> =
        page.options.iter().map(|o| (o.method, o.channels.clone())).collect();
    let path = format!("/pay/{token}");
    let (body, reload) = pages::checkout(&CheckoutView {
        payment: &page.payment,
        project_name: &page.project_name,
        options: &options,
        path: &path,
        error,
        now: OffsetDateTime::now_utc(),
    });
    let status = if error.is_some() { StatusCode::CONFLICT } else { StatusCode::OK };
    Ok(html(status, body, reload && error.is_none()))
}

async fn pay_page(State(state): State<AppState>, Extension(tenant): Host, Path(token): Path<String>) -> Response {
    render(&state, &tenant, &token, None).await.unwrap_or_else(page_error)
}

fn see_other(token: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("/pay/{token}")) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

/// `method=<method>&channel=<bank or wallet>` from the page's form.
async fn pay_method(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Path(token): Path<String>,
    body: Bytes,
) -> Response {
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&body).into_owned().take(8).collect();
    let field = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let Some(method) = field("method").and_then(Method::parse) else {
        return render(&state, &tenant, &token, Some("Choose a payment method.")).await.unwrap_or_else(page_error);
    };
    match checkout::choose(&state, &tenant, &token, method, field("channel").filter(|c| !c.is_empty())).await {
        // Back to the page (a reload must not post again).
        Ok(_) => see_other(&token),
        // Temporary (the Workspace DB did not answer, or the provider's
        // transaction is still being stored): the page says so with `503`
        // and `Retry-After`, never as a refusal, so browsers retry.
        Err(err) if err.status() == StatusCode::SERVICE_UNAVAILABLE => {
            let retry = err.retry_after().unwrap_or(2);
            let message =
                format!("{} This page reloads in a moment.", err.detail().unwrap_or("The payment service is busy."));
            let mut response =
                render(&state, &tenant, &token, Some(&message)).await.unwrap_or_else(|_| err.into_response());
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            let headers = response.headers_mut();
            if let Ok(value) = HeaderValue::from_str(&retry.to_string()) {
                headers.insert(http::header::RETRY_AFTER, value);
            }
            // Back to the page (a GET), which shows the transaction once stored.
            if let Ok(value) = HeaderValue::from_str(&format!("{retry}; url=/pay/{token}")) {
                headers.insert(REFRESH, value);
            }
            response
        }
        Err(err) if matches!(err.code(), ErrorCode::Conflict | ErrorCode::NoPaymentConnection) => {
            let message = err.detail().unwrap_or("This method is not available right now.").to_owned();
            render(&state, &tenant, &token, Some(&message)).await.unwrap_or_else(page_error)
        }
        Err(err) => page_error(err),
    }
}

async fn pay_status(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Path(token): Path<String>,
) -> AppResult<Json<checkout::Status>> {
    Ok(Json(checkout::status(&state, &tenant, &token).await?))
}

/// The provider's QR image, fetched here so the payer's browser never
/// talks to the provider (Midtrans answers an image where it gives no
/// QR string).
async fn pay_qr(State(state): State<AppState>, Extension(tenant): Host, Path(token): Path<String>) -> Response {
    let found: AppResult<Response> = async {
        // Each answer is a fetch from the provider: bounded per payment.
        state.billing.qr_rate.check(&token)?;
        let page = checkout::page(&state, &tenant, &token).await?;
        let url = page
            .payment
            .instructions
            .as_ref()
            .and_then(|i| i.qr_url.clone())
            .filter(|_| page.payment.status == PaymentStatus::Pending)
            .ok_or_else(AppError::not_found)?;
        let mut request = crate::outbound::Request::get(&url);
        request.max_bytes = 512 * 1024;
        let image = crate::outbound::fetch(&state, request).await.map_err(|_| AppError::not_found())?;
        // Only what starts like a PNG or JPEG leaves as an image.
        let kind = sniff(&image.body).filter(|k| k.0 != "application/pdf").ok_or_else(AppError::not_found)?;
        let mut response = (StatusCode::OK, image.body).into_response();
        response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(kind.0));
        response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("private, max-age=300"));
        Ok(response)
    }
    .await;
    found.unwrap_or_else(|err| err.into_response())
}

/// (content type, file extension) of a proof, told from its first bytes.
pub fn sniff(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("image/jpeg", "jpg"))
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(("image/png", "png"))
    } else if bytes.starts_with(b"%PDF-") {
        Some(("application/pdf", "pdf"))
    } else {
        None
    }
}

/// The bytes of the first file part of a `multipart/form-data` body.
pub fn first_file<'a>(content_type: &str, body: &'a [u8]) -> Option<&'a [u8]> {
    let boundary =
        content_type.split(';').map(str::trim).find_map(|part| part.strip_prefix("boundary="))?.trim_matches('"');
    if boundary.is_empty() || boundary.len() > 70 || !content_type.trim_start().starts_with("multipart/form-data") {
        return None;
    }
    let delimiter = format!("--{boundary}");
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let mut rest = body;
    while let Some(start) = find(rest, delimiter.as_bytes()) {
        let part = &rest[start + delimiter.len()..];
        let headers_end = find(part, b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&part[..headers_end]).to_ascii_lowercase();
        let content = &part[headers_end + 4..];
        let closing = format!("\r\n{delimiter}");
        let end = find(content, closing.as_bytes())?;
        if headers.contains("filename=") {
            return Some(&content[..end]);
        }
        rest = &content[end..];
    }
    None
}

/// Looks first, reads later: the payment must wait for a proof, and only
/// one upload of it runs at a time, before its body (up to 5 MiB, within 5
/// minutes) is read.
async fn pay_proof(
    State(state): State<AppState>,
    Extension(tenant): Host,
    Extension(unread): Extension<Unread>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let payment = match admin::proof_wanted(&state, &tenant, &token).await {
        Ok(payment) => payment,
        Err(err) if err.code() == ErrorCode::Conflict => {
            let refusal = Some("No more proofs can be added to this payment.");
            return render(&state, &tenant, &token, refusal).await.unwrap_or_else(page_error);
        }
        Err(err) => return page_error(err),
    };
    let Some(_upload) = state.billing.upload(payment.id) else {
        let refusal = Some("Another upload for this payment is still running.");
        return render(&state, &tenant, &token, refusal).await.unwrap_or_else(page_error);
    };
    let (body, _landed) = match unread.read(&state, body, PROOF_BODY_MAX, PROOF_DEADLINE).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let content_type = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let refusal = match first_file(content_type, &body) {
        None | Some([]) => Some("Choose a file to upload."),
        Some(file) if file.len() > PROOF_MAX => Some("The file is larger than 5 MB."),
        Some(file) => match sniff(file) {
            None => Some("Upload a JPEG, PNG or PDF file."),
            Some((kind, extension)) => match admin::store_proof(&state, &tenant, &payment, kind, extension, file).await
            {
                Ok(()) => return see_other(&token),
                Err(err) if err.code() == ErrorCode::Conflict => Some("No more proofs can be added to this payment."),
                Err(err) => return page_error(err),
            },
        },
    };
    render(&state, &tenant, &token, refusal).await.unwrap_or_else(page_error)
}

/// `GET /renew/<token>`: the price of the next period; creates nothing.
async fn renew_page(State(state): State<AppState>, Extension(tenant): Host, Path(token): Path<String>) -> Response {
    let found: AppResult<Response> = async {
        let r = checkout::renewal(&state, &tenant, &token).await?;
        let name = match &r.offer {
            Some((product, ..)) => product.name.clone(),
            None => repo::billing::product(&state.db, r.subscription.product_id)
                .await?
                .map(|p| p.name)
                .unwrap_or_else(|| r.subscription.entitlement.clone()),
        };
        let offer = r.offer.as_ref().map(|(_, amount, currency)| (*amount, currency.as_str()));
        Ok(html(StatusCode::OK, pages::renew(&name, r.subscription.current_period_end, offer), false))
    }
    .await;
    found.unwrap_or_else(page_error)
}

/// `POST /renew/<token>`: the renewal payment, then its pay page.
async fn renew_submit(State(state): State<AppState>, Extension(tenant): Host, Path(token): Path<String>) -> Response {
    match checkout::create_renewal(&state, &tenant, &token).await {
        Ok(pay) => see_other(&pay),
        Err(err) => page_error(err),
    }
}

async fn receipt_page(State(state): State<AppState>, Extension(tenant): Host, Path(token): Path<String>) -> Response {
    let found: AppResult<Response> = async {
        ensure_ready(&state)?;
        let id = links::open(&links::key(&state).await?, Purpose::Receipt, &token).ok_or_else(AppError::not_found)?;
        let mut conn = connect(&state, tenant.workspace_id).await?;
        let payment = payments::get(&mut conn, id)
            .await?
            .filter(|p| p.receipt_number.is_some())
            .ok_or_else(AppError::not_found)?;
        let notes = payments::credit_notes(&mut conn, id).await?;
        let email = match payment.user_id {
            Some(user_id) if payment.customer_email.is_none() => payments::user_email(&mut conn, user_id).await?,
            _ => None,
        };
        drop(conn);
        let project = repo::projects::get(&state.db, payment.project_id).await?.ok_or_else(AppError::not_found)?;
        let config = settings::ensure(&state, &project).await?;
        // A platform payment's seller is the platform (PLATFORM_LEGAL_NAME), not the billing project.
        let platform = &state.config.platform.seller;
        let seller = if crate::service::billing::checkout::is_platform(&state, &payment).await? {
            pages::Seller { name: &platform.name, address: platform.address.as_deref(), footer: None }
        } else {
            pages::Seller {
                name: config.legal_name.as_deref().unwrap_or(&project.name),
                address: config.legal_address.as_deref(),
                footer: config.receipt_footer.as_deref(),
            }
        };
        let notes: Vec<pages::CreditNote> = notes
            .into_iter()
            .map(|n| pages::CreditNote { number: n.number, amount: n.amount, at: n.created_at })
            .collect();
        Ok(html(StatusCode::OK, pages::receipt(&payment, &seller, email.as_deref(), &notes), false))
    }
    .await;
    found.unwrap_or_else(page_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_are_told_by_their_content() {
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0]), Some(("image/jpeg", "jpg")));
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n...."), Some(("image/png", "png")));
        assert_eq!(sniff(b"%PDF-1.7\n"), Some(("application/pdf", "pdf")));
        for bad in [&b"<html><script>"[..], b"GIF89a", b"MZ\x90\x00", b"", b"<svg xmlns"] {
            assert_eq!(sniff(bad), None);
        }
    }

    #[test]
    fn the_file_of_a_form_is_found() {
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n\
                     --XyZ\r\nContent-Disposition: form-data; name=\"proof\"; filename=\"a.png\"\r\n\
                     Content-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\nDATA\r\n--XyZ--\r\n";
        let file = first_file("multipart/form-data; boundary=XyZ", body);
        assert_eq!(file, Some(&b"\x89PNG\r\n\x1a\nDATA"[..]));
        assert_eq!(first_file("multipart/form-data; boundary=\"XyZ\"", body), file);
        assert_eq!(first_file("multipart/form-data; boundary=other", body), None);
        assert_eq!(first_file("application/x-www-form-urlencoded", body), None);
        assert_eq!(first_file("multipart/form-data", body), None);
        // Cut off before the closing delimiter: not a file.
        assert_eq!(first_file("multipart/form-data; boundary=XyZ", &body[..body.len() - 12]), None);
    }
}
