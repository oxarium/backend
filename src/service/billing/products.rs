//! Products and price versions (BL-03).

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::model::{Interval, ProductKind, is_money};
use crate::billing::{connect, ensure_ready};
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::params;
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::billing::{MAX_PRODUCTS, PRODUCT_KEY_CONSTRAINT, PriceRow, ProductRow};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::billing::approvals::{self, Held};
use crate::service::billing::settings;
use crate::service::projects::project_access;
use crate::service::variables::Outcome;
use crate::state::AppState;

/// Ledger units per currency unit are kept in millionths.
pub const RATE_SCALE: i64 = 1_000_000;
const RATE_MAX: f64 = 1_000_000.0;

pub fn rate_to_micros(rate: f64) -> Option<i64> {
    let micros = (rate * RATE_SCALE as f64).round();
    (rate.is_finite() && rate > 0.0 && rate <= RATE_MAX && micros >= 1.0).then_some(micros as i64)
}

/// What paying `amount` credits at `rate_micros`, rounded down; `None` when
/// it is nothing or more than one ledger entry may move.
pub fn credit_for(amount: i64, rate_micros: i64) -> Option<i64> {
    let credit = i128::from(amount) * i128::from(rate_micros) / i128::from(RATE_SCALE);
    i64::try_from(credit).ok().filter(|c| crate::billing::model::is_money(*c))
}

#[derive(Debug, Serialize)]
pub struct TopUp {
    pub ledger: String,
    pub credit: Option<i64>,
    pub rate: Option<f64>,
    pub min_amount: Option<i64>,
    pub max_amount: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct PriceVersion {
    pub version: i32,
    pub amount: Option<i64>,
    pub interval: Option<String>,
    pub credit: Option<i64>,
    pub rate: Option<f64>,
    pub min_amount: Option<i64>,
    pub max_amount: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// `Product` of the contract (`prices`: only when one product is read).
#[derive(Debug, Serialize)]
pub struct Product {
    pub id: Uuid,
    pub project_id: Uuid,
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub currency: String,
    pub amount: Option<i64>,
    pub interval: Option<String>,
    pub entitlement: Option<String>,
    pub access_days: Option<i32>,
    pub grace_days: i32,
    pub top_up: Option<TopUp>,
    pub active: bool,
    pub price_version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prices: Option<Vec<PriceVersion>>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

fn rate_of(micros: Option<i64>) -> Option<f64> {
    micros.map(|m| m as f64 / RATE_SCALE as f64)
}

pub fn view(row: ProductRow, currency: &str, prices: Option<Vec<PriceRow>>) -> Product {
    Product {
        id: row.id,
        project_id: row.project_id,
        key: row.key,
        name: row.name,
        description: row.description,
        kind: row.kind,
        currency: currency.to_owned(),
        amount: row.amount,
        interval: row.interval,
        entitlement: row.entitlement,
        access_days: row.access_days,
        grace_days: row.grace_days,
        top_up: row.ledger.map(|ledger| TopUp {
            ledger,
            credit: row.credit,
            rate: rate_of(row.rate_micros),
            min_amount: row.min_amount,
            max_amount: row.max_amount,
        }),
        active: row.active,
        price_version: row.price_version,
        prices: prices.map(|rows| {
            rows.into_iter()
                .map(|p| PriceVersion {
                    version: p.version,
                    amount: p.amount,
                    interval: p.interval,
                    credit: p.credit,
                    rate: rate_of(p.rate_micros),
                    min_amount: p.min_amount,
                    max_amount: p.max_amount,
                    created_at: p.created_at,
                })
                .collect()
        }),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

pub fn is_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    (1..=40).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    pub active: Option<String>,
}

pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid, query: ListQuery) -> AppResult<Vec<Product>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingRead, project.id)?;
    ensure_ready(state)?;
    let active = match query.active.as_deref() {
        None | Some("") => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => return Err(AppError::field("active", "invalid_value")),
    };
    let currency = settings::ensure(state, &project).await?.currency;
    let rows = repo::billing::products(&state.db, project.id, active).await?;
    Ok(rows.into_iter().map(|row| view(row, &currency, None)).collect())
}

pub async fn get(state: &AppState, caller: &Caller, product_id: Uuid) -> AppResult<Product> {
    let row = repo::billing::product(&state.db, product_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, row.project_id).await?;
    access.require_in_project(Action::BillingRead, project.id)?;
    ensure_ready(state)?;
    let currency = settings::ensure(state, &project).await?.currency;
    let prices = repo::billing::prices(&state.db, row.id).await?;
    Ok(view(row, &currency, Some(prices)))
}

fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TopUpInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_amount: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<i64>,
}

/// `NewProduct` and `ProductUpdate` (`key` and `kind` only when creating).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProductInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default, deserialize_with = "nullable")]
    pub description: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default, deserialize_with = "nullable")]
    pub entitlement: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none", default, deserialize_with = "nullable")]
    pub access_days: Option<Option<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_up: Option<TopUpInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

fn money(field: &str, value: Option<i64>, errors: &mut Vec<FieldError>) -> Option<i64> {
    let value = value?;
    if !is_money(value) {
        errors.push(FieldError::new(field, "out_of_range"));
    }
    Some(value)
}

/// Applies `input` to `row` and checks the result as a whole. Returns
/// whether the price changed.
fn apply(row: &mut ProductRow, input: ProductInput, creating: bool, errors: &mut Vec<FieldError>) -> bool {
    let before = (row.amount, row.interval.clone(), row.credit, row.rate_micros, row.min_amount, row.max_amount);
    let kind = ProductKind::parse(&row.kind);
    if !creating && (input.key.is_some() || input.kind.is_some()) {
        errors.push(FieldError::new(if input.key.is_some() { "key" } else { "kind" }, "not_allowed"));
    }
    if let Some(name) = input.name {
        row.name = name.trim().to_owned();
    }
    if row.name.is_empty() {
        errors.push(FieldError::new("name", "required"));
    } else if row.name.chars().count() > 80 || row.name.chars().any(char::is_control) {
        errors.push(FieldError::new("name", "invalid_format"));
    }
    if let Some(description) = input.description {
        row.description = description.map(|d| d.trim().to_owned()).filter(|d| !d.is_empty());
        if row.description.as_ref().is_some_and(|d| d.chars().count() > 300 || d.chars().any(char::is_control)) {
            errors.push(FieldError::new("description", "invalid_format"));
        }
    }
    if let Some(active) = input.active {
        row.active = active;
    }
    if let Some(entitlement) = input.entitlement {
        if entitlement.as_deref().is_some_and(|e| !is_key(e)) {
            errors.push(FieldError::new("entitlement", "invalid_format"));
        }
        row.entitlement = entitlement;
    }
    if let Some(days) = input.access_days {
        row.access_days = days.map(|d| i32::try_from(d).unwrap_or(0));
        if days.is_some_and(|d| !(1..=36_500).contains(&d)) {
            errors.push(FieldError::new("access_days", "out_of_range"));
        }
    }
    if let Some(days) = input.grace_days {
        row.grace_days = i32::try_from(days).unwrap_or(-1);
        if !(0..=7).contains(&days) {
            errors.push(FieldError::new("grace_days", "out_of_range"));
        }
    }
    if let Some(amount) = money("amount", input.amount, errors) {
        row.amount = Some(amount);
    }
    if let Some(interval) = input.interval {
        if Interval::parse(&interval).is_none() {
            errors.push(FieldError::new("interval", "invalid_value"));
        }
        row.interval = Some(interval);
    }
    let top_up_given = input.top_up.is_some();
    if let Some(top_up) = input.top_up {
        if creating {
            row.ledger = top_up.ledger;
        } else if top_up.ledger.is_some_and(|l| Some(&l) != row.ledger.as_ref()) {
            errors.push(FieldError::new("top_up.ledger", "not_allowed"));
        }
        if let Some(credit) = top_up.credit {
            if !is_money(credit) {
                errors.push(FieldError::new("top_up.credit", "out_of_range"));
            }
            // A pack and a range exclude each other: the last one given wins.
            row.credit = Some(credit);
            (row.rate_micros, row.min_amount, row.max_amount) = (None, None, None);
        }
        if let Some(rate) = top_up.rate {
            match rate_to_micros(rate) {
                Some(micros) => row.rate_micros = Some(micros),
                None => errors.push(FieldError::new("top_up.rate", "out_of_range")),
            }
            row.credit = None;
            row.amount = None;
            if top_up.credit.is_some() {
                errors.push(FieldError::new("top_up.rate", "not_allowed"));
            }
        }
        if let Some(min) = money("top_up.min_amount", top_up.min_amount, errors) {
            row.min_amount = Some(min);
        }
        if let Some(max) = money("top_up.max_amount", top_up.max_amount, errors) {
            row.max_amount = Some(max);
        }
    }
    // The whole, by kind (the table's CHECK says the same).
    match kind {
        Some(ProductKind::OneTime | ProductKind::Subscription) => {
            if row.amount.is_none() {
                errors.push(FieldError::new("amount", "required"));
            }
            if top_up_given {
                errors.push(FieldError::new("top_up", "not_allowed"));
            }
            if kind == Some(ProductKind::Subscription) {
                if row.interval.is_none() {
                    errors.push(FieldError::new("interval", "required"));
                }
                if row.entitlement.is_none() {
                    errors.push(FieldError::new("entitlement", "required"));
                }
                if row.access_days.is_some() {
                    errors.push(FieldError::new("access_days", "not_allowed"));
                }
            } else if row.interval.is_some() {
                errors.push(FieldError::new("interval", "not_allowed"));
            }
        }
        Some(ProductKind::TopUp) => {
            if row.ledger.is_none() {
                errors.push(FieldError::new("top_up.ledger", "required"));
            }
            if row.interval.is_some() || row.entitlement.is_some() || row.access_days.is_some() {
                errors.push(FieldError::new("top_up", "invalid_value"));
            }
            match (row.credit, row.rate_micros) {
                (Some(_), None) => {
                    if row.amount.is_none() {
                        errors.push(FieldError::new("amount", "required"));
                    }
                }
                (None, Some(rate)) => match (row.min_amount, row.max_amount) {
                    (Some(min), Some(max)) if min <= max => {
                        // The smallest payment must credit something.
                        if is_money(min) && credit_for(min, rate).is_none() {
                            errors.push(FieldError::new("top_up.min_amount", "out_of_range"));
                        }
                    }
                    (Some(_), Some(_)) => errors.push(FieldError::new("top_up.max_amount", "out_of_range")),
                    (None, _) => errors.push(FieldError::new("top_up.min_amount", "required")),
                    (_, None) => errors.push(FieldError::new("top_up.max_amount", "required")),
                },
                _ => errors.push(FieldError::new("top_up.credit", "required")),
            }
        }
        None => errors.push(FieldError::new("kind", if row.kind.is_empty() { "required" } else { "invalid_value" })),
    }
    before != (row.amount, row.interval.clone(), row.credit, row.rate_micros, row.min_amount, row.max_amount)
}

/// Who may write: developers until the project has payments, admins after
/// (billing.md "Permissions"). A token's write is checked the same way,
/// then held for approval (`billing.product`).
fn authorize_write(access: &crate::policy::Access, project_id: Uuid, locked: bool) -> AppResult<()> {
    access.require_in_project(if locked { Action::ProductWriteLive } else { Action::ProductWrite }, project_id)
}

/// What approvers read about a product write.
fn describe(row: &ProductRow, currency: &str, verb: &str) -> String {
    let price = match (row.amount, row.interval.as_deref()) {
        (Some(amount), Some(interval)) => format!(", {amount} {currency}/{interval}"),
        (Some(amount), None) => format!(", {amount} {currency}"),
        _ => String::new(),
    };
    let access = row.entitlement.as_deref().map(|e| format!(", gives {e}")).unwrap_or_default();
    format!("{verb} {} ({}{price}{access})", row.key, row.kind)
}

pub async fn create(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    input: ProductInput,
) -> AppResult<Outcome<Product>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProductWrite, project.id)?;
    ensure_ready(state)?;
    let settings = settings::ensure(state, &project).await?;
    authorize_write(&access, project.id, settings.locked)?;
    let request = caller.principal.is_token().then(|| input.clone());
    let mut errors = Vec::new();
    let key = input.key.clone().unwrap_or_default();
    if !is_key(&key) {
        errors.push(FieldError::new("key", if key.is_empty() { "required" } else { "invalid_format" }));
    }
    let now = OffsetDateTime::now_utc();
    let mut row = ProductRow {
        id: Uuid::now_v7(),
        workspace_id: project.workspace_id,
        project_id: project.id,
        key,
        name: String::new(),
        description: None,
        kind: input.kind.clone().unwrap_or_default(),
        active: true,
        archived_at: None,
        entitlement: None,
        access_days: None,
        grace_days: 0,
        ledger: None,
        price_version: 1,
        amount: None,
        interval: None,
        credit: None,
        rate_micros: None,
        min_amount: None,
        max_amount: None,
        created_at: now,
        updated_at: now,
    };
    apply(&mut row, input, true, &mut errors);
    if !errors.is_empty() {
        errors.dedup_by(|a, b| a.field == b.field && a.code == b.code);
        return Err(AppError::validation(errors));
    }
    if let Some(ledger) = &row.ledger {
        let known = repo::ledgers::get(&state.db, project.workspace_id, ledger).await?;
        if !known.is_some_and(|l| l.in_scope_of(project.id)) {
            return Err(AppError::field("top_up.ledger", "not_found"));
        }
    }
    if let Some(input) = request {
        let detail = describe(&row, &settings.currency, "create");
        let held = Held::ProductCreate { project_id: project.id, input };
        let approval =
            approvals::hold(state, caller, project.workspace_id, Some(project.id), held, detail, None).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    if repo::billing::count_products(&mut *tx, project.id).await? >= MAX_PRODUCTS {
        return Err(AppError::conflict(ErrorCode::Conflict, "A project can have at most 100 products."));
    }
    let saved = match repo::billing::put_product(&mut *tx, &row).await {
        Ok(saved) => saved,
        Err(err) if unique_violation(&err) == Some(PRODUCT_KEY_CONSTRAINT) => {
            return Err(AppError::conflict(ErrorCode::NameTaken, "A product with this key already exists."));
        }
        Err(err) => return Err(err.into()),
    };
    repo::billing::insert_price(&mut *tx, &saved).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "billing.product_created")
            .resource(Resource::new("product", saved.id, &saved.key))
            .project(project.id)
            .meta(json!({ "kind": saved.kind, "amount": saved.amount, "interval": saved.interval })),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(view(saved, &settings.currency, None)))
}

pub async fn update(
    state: &AppState,
    caller: &Caller,
    product_id: Uuid,
    input: ProductInput,
) -> AppResult<Outcome<Product>> {
    let found = repo::billing::product(&state.db, product_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, found.project_id).await?;
    access.require_in_project(Action::ProductWrite, project.id)?;
    ensure_ready(state)?;
    let settings = settings::ensure(state, &project).await?;
    authorize_write(&access, project.id, settings.locked)?;
    let request = caller.principal.is_token().then(|| input.clone());
    let mut tx = state.db.begin().await?;
    let mut row = repo::billing::lock_product(&mut *tx, product_id)
        .await?
        .filter(|row| row.archived_at.is_none())
        .ok_or_else(AppError::not_found)?;
    let mut errors = Vec::new();
    let repriced = apply(&mut row, input, false, &mut errors);
    if !errors.is_empty() {
        errors.dedup_by(|a, b| a.field == b.field && a.code == b.code);
        return Err(AppError::validation(errors));
    }
    if let Some(input) = request {
        drop(tx);
        let verb = if row.active { "change" } else { "archive" };
        let detail = describe(&row, &settings.currency, verb);
        let held = Held::ProductUpdate { product_id, input };
        let approval =
            approvals::hold(state, caller, project.workspace_id, Some(project.id), held, detail, None).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    if repriced {
        row.price_version += 1;
    }
    let saved = repo::billing::put_product(&mut *tx, &row).await?;
    if repriced {
        repo::billing::insert_price(&mut *tx, &saved).await?;
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(
                Some(project.workspace_id),
                if repriced { "billing.product_repriced" } else { "billing.product_updated" },
            )
            .resource(Resource::new("product", saved.id, &saved.key))
            .project(project.id)
            .meta(json!({ "price_version": saved.price_version, "amount": saved.amount, "active": saved.active })),
    )
    .await?;
    tx.commit().await?;
    let prices = repo::billing::prices(&state.db, saved.id).await?;
    Ok(Outcome::Applied(view(saved, &settings.currency, Some(prices))))
}

/// Deletes the product, or archives it when a payment names it.
pub async fn delete(state: &AppState, caller: &Caller, product_id: Uuid) -> AppResult<()> {
    let found = repo::billing::product(&state.db, product_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, found.project_id).await?;
    access.require_in_project(Action::ProductDelete, project.id)?;
    ensure_ready(state)?;
    if found.archived_at.is_some() {
        return Err(AppError::not_found());
    }
    // A project without payments has unlocked settings and nothing to keep.
    let locked = repo::billing::settings(&state.db, project.id).await?.is_some_and(|s| s.locked);
    let used = if locked {
        let mut conn = connect(state, project.workspace_id).await?;
        conn.query_opt::<serde_json::Value>(
            "SELECT jsonb_build_object('id', id) FROM billing.payments WHERE product_id = $1::uuid LIMIT 1",
            params![found.id],
        )
        .await?
        .is_some()
    } else {
        false
    };
    let mut tx = state.db.begin().await?;
    if used {
        repo::billing::archive_product(&mut *tx, found.id).await?;
    } else {
        repo::billing::delete_product(&mut *tx, found.id).await?;
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(
                Some(project.workspace_id),
                if used { "billing.product_archived" } else { "billing.product_deleted" },
            )
            .resource(Resource::new("product", found.id, &found.key))
            .project(project.id),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank(kind: &str) -> ProductRow {
        ProductRow {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            project_id: Uuid::nil(),
            key: "k".to_owned(),
            name: String::new(),
            description: None,
            kind: kind.to_owned(),
            active: true,
            archived_at: None,
            entitlement: None,
            access_days: None,
            grace_days: 0,
            ledger: None,
            price_version: 1,
            amount: None,
            interval: None,
            credit: None,
            rate_micros: None,
            min_amount: None,
            max_amount: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn input(json: serde_json::Value) -> ProductInput {
        serde_json::from_value(json).unwrap_or_default()
    }

    fn check(kind: &str, body: serde_json::Value) -> (ProductRow, Vec<String>) {
        let mut row = blank(kind);
        let mut errors = Vec::new();
        apply(&mut row, input(body), true, &mut errors);
        (row, errors.into_iter().map(|e| format!("{}:{}", e.field, e.code)).collect())
    }

    #[test]
    fn rates_are_exact_integers_inside() {
        assert_eq!(rate_to_micros(1.0), Some(1_000_000));
        assert_eq!(rate_to_micros(0.001), Some(1_000));
        assert_eq!(rate_to_micros(0.1), Some(100_000));
        assert_eq!(rate_to_micros(0.0), None);
        assert_eq!(rate_to_micros(-1.0), None);
        assert_eq!(rate_to_micros(f64::NAN), None);
        assert_eq!(rate_to_micros(0.000_000_1), None);
        assert_eq!(rate_to_micros(2_000_000.0), None);
        assert_eq!(credit_for(50_000, 1_000), Some(50));
        assert_eq!(credit_for(1_999, 1_000), Some(1));
        assert_eq!(credit_for(999, 1_000), None);
        assert_eq!(credit_for(999_999_999_999, 1_000_000_000_000), None);
        assert_eq!(credit_for(3, 333_333), None);
        assert_eq!(credit_for(4, 333_333), Some(1));
    }

    #[test]
    fn products_are_checked_by_kind() {
        let (row, errors) = check("one_time", json!({ "name": "Lifetime", "amount": 250_000, "entitlement": "pro" }));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!((row.amount, row.entitlement.as_deref()), (Some(250_000), Some("pro")));
        let (_, errors) = check("one_time", json!({ "name": "x" }));
        assert_eq!(errors, ["amount:required"]);
        let (_, errors) = check("one_time", json!({ "name": "x", "amount": 0, "interval": "month" }));
        assert_eq!(errors, ["amount:out_of_range", "interval:not_allowed"]);

        let (_, errors) = check("subscription", json!({ "name": "Pro", "amount": 99_000 }));
        assert_eq!(errors, ["interval:required", "entitlement:required"]);
        let (row, errors) = check(
            "subscription",
            json!({ "name": "Pro", "amount": 99_000, "interval": "month", "entitlement": "pro", "grace_days": 3 }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(row.grace_days, 3);
        let (_, errors) = check(
            "subscription",
            json!({ "name": "Pro", "amount": 1, "interval": "week", "entitlement": "Pro", "grace_days": 8 }),
        );
        assert_eq!(errors, ["entitlement:invalid_format", "grace_days:out_of_range", "interval:invalid_value"]);

        let (row, errors) = check(
            "top_up",
            json!({ "name": "100 credits", "amount": 10_000, "top_up": { "ledger": "credits", "credit": 100 } }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!((row.ledger.as_deref(), row.credit, row.amount), (Some("credits"), Some(100), Some(10_000)));
        let (row, errors) = check(
            "top_up",
            json!({ "name": "Any", "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }),
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!((row.rate_micros, row.amount, row.credit), (Some(10_000), None, None));
        // The smallest payment would credit nothing.
        let (_, errors) = check(
            "top_up",
            json!({ "name": "Any", "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 50, "max_amount": 100 } }),
        );
        assert_eq!(errors, ["top_up.min_amount:out_of_range"]);
        let (_, errors) = check("top_up", json!({ "name": "Any", "top_up": { "ledger": "credits" } }));
        assert_eq!(errors, ["top_up.credit:required"]);
        let (_, errors) = check("gift", json!({ "name": "x", "amount": 5 }));
        assert_eq!(errors, ["kind:invalid_value"]);
    }

    #[test]
    fn only_price_fields_make_a_new_version() {
        let (mut row, _) = check(
            "subscription",
            json!({ "name": "Pro", "amount": 99_000, "interval": "month", "entitlement": "pro" }),
        );
        let mut errors = Vec::new();
        assert!(!apply(
            &mut row,
            input(json!({ "name": "Pro plan", "grace_days": 2, "active": false, "description": null })),
            false,
            &mut errors
        ));
        assert!(apply(&mut row, input(json!({ "amount": 109_000 })), false, &mut errors));
        assert!(!apply(&mut row, input(json!({ "amount": 109_000 })), false, &mut errors));
        assert!(apply(&mut row, input(json!({ "interval": "year" })), false, &mut errors));
        assert!(errors.is_empty());
        apply(&mut row, input(json!({ "key": "other" })), false, &mut errors);
        apply(&mut row, input(json!({ "kind": "one_time" })), false, &mut errors);
        assert_eq!(errors.len(), 2);
    }
}
