//! Ledgers (billing.md "Ledger"): definitions in the control plane,
//! balances and entries in the Workspace DB ([`crate::billing::ledger`]).

use std::sync::Arc;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::ledger::{self, Balance, Entry, KEY_MAX, KEY_MIN, Origin, Post, REASON_MAX, REFERENCE_MAX};
use crate::billing::model::{Direction, is_money};
use crate::billing::{self, connect, ensure_ledger};
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::policy::{Action, workspace_access};
use crate::principal::{Caller, Principal};
use crate::repo::ledgers::{LedgerRow, MAX_PER_WORKSPACE, NAME_CONSTRAINT, NewLedger};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::billing::approvals::{self as held, Held};
use crate::service::variables::Outcome;
use crate::state::AppState;
use crate::validation::{Page, PageRequest};

#[derive(Debug, Serialize)]
pub struct Integrity {
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
}

/// `Ledger` of the contract.
#[derive(Debug, Serialize)]
pub struct Ledger {
    pub name: String,
    pub unit: String,
    pub scale: i32,
    pub scope: String,
    pub project_id: Option<Uuid>,
    pub allow_negative: bool,
    pub min_balance: i64,
    pub credit_by: String,
    pub accounts: i64,
    pub total: i64,
    pub integrity: Integrity,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn view(row: LedgerRow, accounts: i64, total: i64) -> Ledger {
    Ledger {
        name: row.name,
        unit: row.unit,
        scale: row.scale,
        scope: row.scope,
        project_id: row.project_id,
        allow_negative: row.allow_negative,
        min_balance: row.min_balance,
        credit_by: row.credit_by,
        accounts,
        total,
        integrity: Integrity { status: row.integrity_status, checked_at: row.integrity_checked_at },
        created_at: row.created_at,
    }
}

pub fn is_ledger_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=30).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// A ledger of the workspace by name (`404` when unknown), cached for a few
/// seconds: the server API looks it up on every credit and debit.
pub async fn definition(state: &AppState, workspace_id: Uuid, name: &str) -> AppResult<Arc<LedgerRow>> {
    if !is_ledger_name(name) {
        return Err(AppError::not_found());
    }
    let key = (workspace_id, name.to_owned());
    if let Some(cached) = state.billing.ledgers.get(&key) {
        return cached.ok_or_else(AppError::not_found);
    }
    let epoch = state.billing.ledgers.epoch();
    let found = repo::ledgers::get(&state.db, workspace_id, name).await?.map(Arc::new);
    state.billing.ledgers.insert_if_epoch(epoch, key, found.clone());
    found.ok_or_else(AppError::not_found)
}

pub async fn list(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<Ledger>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingRead)?;
    ensure_ledger(state)?;
    let rows = repo::ledgers::list(&state.db, workspace_id).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let totals = ledger::totals(&mut connect(state, workspace_id).await?).await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let (accounts, total) =
                totals.iter().find(|t| t.ledger == row.name).map_or((0, 0), |t| (t.accounts, t.total));
            view(row, accounts, total)
        })
        .collect())
}

#[derive(Debug, Default, Deserialize)]
pub struct NewLedgerRequest {
    pub name: Option<String>,
    pub unit: Option<String>,
    pub scale: Option<i64>,
    pub scope: Option<String>,
    pub project_id: Option<String>,
    pub allow_negative: Option<bool>,
    pub min_balance: Option<i64>,
    pub credit_by: Option<String>,
}

/// `allow_negative` and `min_balance` together: a floor below zero needs
/// `allow_negative`; without it the floor is zero.
fn floor_fields(allow_negative: bool, min_balance: Option<i64>, errors: &mut Vec<FieldError>) -> i64 {
    match min_balance {
        Some(min) if min > 0 => {
            errors.push(FieldError::new("min_balance", "out_of_range"));
            0
        }
        Some(min) if min < 0 && !allow_negative => {
            errors.push(FieldError::new("min_balance", "requires_allow_negative"));
            0
        }
        Some(min) => min,
        // "Allowed to go negative" without a floor: no lower bound.
        None if allow_negative => i64::MIN,
        None => 0,
    }
}

pub async fn create(state: &AppState, caller: &Caller, workspace_id: Uuid, req: NewLedgerRequest) -> AppResult<Ledger> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::LedgerAdmin)?;
    ensure_ledger(state)?;
    let mut errors = Vec::new();
    let name = req.name.unwrap_or_default();
    if !is_ledger_name(&name) {
        errors.push(FieldError::new("name", if name.is_empty() { "required" } else { "invalid_format" }));
    }
    let unit = req.unit.unwrap_or_default().trim().to_owned();
    if unit.is_empty() {
        errors.push(FieldError::new("unit", "required"));
    } else if unit.chars().count() > 12 || unit.chars().any(char::is_control) {
        errors.push(FieldError::new("unit", "invalid_format"));
    }
    let scale = req.scale.unwrap_or(0);
    if !(0..=6).contains(&scale) {
        errors.push(FieldError::new("scale", "out_of_range"));
    }
    let scope = req.scope.unwrap_or_else(|| "workspace".to_owned());
    let project_id = match (scope.as_str(), req.project_id.as_deref()) {
        ("workspace", None) => None,
        ("workspace", Some(_)) => {
            errors.push(FieldError::new("project_id", "not_allowed"));
            None
        }
        ("project", Some(raw)) => match Uuid::try_parse(raw) {
            Ok(id) => Some(id),
            Err(_) => {
                errors.push(FieldError::new("project_id", "invalid_format"));
                None
            }
        },
        ("project", None) => {
            errors.push(FieldError::new("project_id", "required"));
            None
        }
        _ => {
            errors.push(FieldError::new("scope", "invalid_value"));
            None
        }
    };
    let allow_negative = req.allow_negative.unwrap_or(false);
    let min_balance = floor_fields(allow_negative, req.min_balance, &mut errors);
    let credit_by = req.credit_by.unwrap_or_else(|| "admins".to_owned());
    if !matches!(credit_by.as_str(), "admins" | "projects") {
        errors.push(FieldError::new("credit_by", "invalid_value"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    if let Some(project_id) = project_id {
        let project = repo::projects::get(&state.db, project_id).await?;
        if project.is_none_or(|p| p.workspace_id != workspace_id) {
            return Err(AppError::field("project_id", "not_found"));
        }
    }

    // The Workspace DB's copy first: an entry needs it, the control plane's
    // row makes the ledger exist. A copy without a row is harmless and is
    // overwritten by the next create.
    let mut conn = connect(state, workspace_id).await?;
    let mut tx = state.db.begin().await?;
    repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    if repo::ledgers::count(&mut *tx, workspace_id).await? >= MAX_PER_WORKSPACE {
        return Err(AppError::conflict(ErrorCode::Conflict, "A workspace can have at most 20 ledgers."));
    }
    let new = NewLedger {
        workspace_id,
        name: &name,
        unit: &unit,
        scale: i32::try_from(scale).unwrap_or(0),
        scope: &scope,
        project_id,
        allow_negative,
        min_balance,
        credit_by: &credit_by,
    };
    let row = match repo::ledgers::insert(&mut *tx, &new).await {
        Ok(row) => row,
        Err(err) if unique_violation(&err) == Some(NAME_CONSTRAINT) => {
            return Err(AppError::conflict(ErrorCode::NameTaken, "A ledger with this name already exists."));
        }
        Err(err) => return Err(err.into()),
    };
    ledger::put_definition(&mut conn, &name, &scope, project_id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(Some(workspace_id), "ledger.created").resource(Resource::new("ledger", row.id, &row.name)).meta(
            json!({ "unit": row.unit, "scale": row.scale, "scope": row.scope, "project_id": row.project_id,
                    "allow_negative": row.allow_negative, "min_balance": row.min_balance,
                    "credit_by": row.credit_by }),
        ),
    )
    .await?;
    tx.commit().await?;
    state.billing.forget_ledger(workspace_id, &name);
    Ok(view(row, 0, 0))
}

#[derive(Debug, Default, Deserialize)]
pub struct LedgerUpdate {
    pub allow_negative: Option<bool>,
    pub min_balance: Option<i64>,
    pub credit_by: Option<String>,
}

pub async fn update(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    name: &str,
    req: LedgerUpdate,
) -> AppResult<Ledger> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::LedgerAdmin)?;
    ensure_ledger(state)?;
    let mut tx = state.db.begin().await?;
    let current = repo::ledgers::lock(&mut *tx, workspace_id, name).await?.ok_or_else(AppError::not_found)?;
    let mut errors = Vec::new();
    let allow_negative = req.allow_negative.unwrap_or(current.allow_negative);
    // Turning negatives off returns the floor to zero; otherwise a floor
    // left out stays what it was.
    let asked = match (req.min_balance, allow_negative) {
        (Some(min), _) => Some(min),
        (None, false) => Some(0),
        (None, true) if current.allow_negative => Some(current.min_balance),
        (None, true) => None,
    };
    let min_balance = floor_fields(allow_negative, asked, &mut errors);
    let credit_by = req.credit_by.unwrap_or_else(|| current.credit_by.clone());
    if !matches!(credit_by.as_str(), "admins" | "projects") {
        errors.push(FieldError::new("credit_by", "invalid_value"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let row = repo::ledgers::update(&mut *tx, current.id, allow_negative, min_balance, &credit_by).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "ledger.updated")
            .resource(Resource::new("ledger", row.id, &row.name))
            .meta(json!({ "allow_negative": row.allow_negative, "min_balance": row.min_balance,
                    "credit_by": row.credit_by })),
    )
    .await?;
    tx.commit().await?;
    state.billing.forget_ledger(workspace_id, name);
    let totals = ledger::totals(&mut connect(state, workspace_id).await?).await?;
    let (accounts, total) = totals.iter().find(|t| t.ledger == row.name).map_or((0, 0), |t| (t.accounts, t.total));
    Ok(view(row, accounts, total))
}

/// Deletes a ledger that has no entries (`409 conflict` otherwise).
pub async fn delete(state: &AppState, caller: &Caller, workspace_id: Uuid, name: &str) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::LedgerAdmin)?;
    ensure_ledger(state)?;
    repo::ledgers::get(&state.db, workspace_id, name).await?.ok_or_else(AppError::not_found)?;
    // First, because on its way it asks the control database itself.
    let mut conn = connect(state, workspace_id).await?;
    let mut tx = state.db.begin().await?;
    let row = repo::ledgers::lock(&mut *tx, workspace_id, name).await?.ok_or_else(AppError::not_found)?;
    let in_use = repo::billing::product_crediting_ledger(&mut *tx, workspace_id, name).await?;
    if let Some(product) = in_use {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            format!("The top-up product `{product}` credits this ledger; delete the product first."),
        ));
    }
    // The Workspace DB decides: its foreign keys refuse while an entry
    // exists, and from here on no entry can be written to the name.
    if !ledger::delete_definition(&mut conn, name).await? {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "The ledger has entries; entries are never deleted, so the ledger stays.",
        ));
    }
    repo::ledgers::delete(&mut *tx, row.id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(Some(workspace_id), "ledger.deleted").resource(Resource::new("ledger", row.id, &row.name)),
    )
    .await?;
    tx.commit().await?;
    state.billing.forget_ledger(workspace_id, name);
    Ok(())
}

/// `(balance, user)` of the last row of a page.
fn encode_balance_cursor(balance: i64, user_id: Uuid) -> String {
    BASE64URL_NOPAD.encode(format!("{balance}:{user_id}").as_bytes())
}

fn decode_balance_cursor(raw: &str) -> Option<(i64, Uuid)> {
    let bytes = (raw.len() <= 128).then(|| BASE64URL_NOPAD.decode(raw.as_bytes()).ok()).flatten()?;
    let text = String::from_utf8(bytes).ok()?;
    let (balance, user_id) = text.split_once(':')?;
    Some((balance.parse().ok()?, Uuid::try_parse(user_id).ok()?))
}

#[derive(Debug, Default, Deserialize)]
pub struct BalancesQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub user_id: Option<String>,
}

fn limit_of(raw: Option<&str>, errors: &mut Vec<FieldError>) -> i64 {
    match raw {
        None => 50,
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                errors.push(FieldError::new("limit", "out_of_range"));
                50
            }
        },
    }
}

fn optional_id(field: &str, raw: Option<&str>, errors: &mut Vec<FieldError>) -> Option<Uuid> {
    let raw = raw.filter(|r| !r.is_empty())?;
    let parsed = Uuid::try_parse(raw).ok();
    if parsed.is_none() {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    parsed
}

pub async fn balances(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    name: &str,
    query: BalancesQuery,
) -> AppResult<Page<Balance>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingDataRead)?;
    ensure_ledger(state)?;
    let mut errors = Vec::new();
    let limit = limit_of(query.limit.as_deref(), &mut errors);
    let user_id = optional_id("user_id", query.user_id.as_deref(), &mut errors);
    let after = match query.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(raw) => {
            let decoded = decode_balance_cursor(raw);
            if decoded.is_none() {
                errors.push(FieldError::new("cursor", "invalid_format"));
            }
            decoded
        }
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let row = definition(state, workspace_id, name).await?;
    let mut conn = connect(state, workspace_id).await?;
    let mut rows = ledger::balances(&mut conn, &row.name, user_id, after, limit + 1).await?;
    let more = rows.len() > usize::try_from(limit).unwrap_or(50);
    rows.truncate(usize::try_from(limit).unwrap_or(50));
    let next_cursor =
        if more { rows.last().map(|last| encode_balance_cursor(last.balance, last.user_id)) } else { None };
    Ok(Page { data: rows, next_cursor })
}

#[derive(Debug, Default, Deserialize)]
pub struct EntriesQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub user_id: Option<String>,
    pub project_id: Option<String>,
}

pub async fn entries(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    name: &str,
    query: EntriesQuery,
) -> AppResult<Page<Entry>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingDataRead)?;
    ensure_ledger(state)?;
    let mut v = crate::validation::Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    v.finish()?;
    let mut errors = Vec::new();
    let user_id = optional_id("user_id", query.user_id.as_deref(), &mut errors);
    let project_id = optional_id("project_id", query.project_id.as_deref(), &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let row = definition(state, workspace_id, name).await?;
    let mut conn = connect(state, workspace_id).await?;
    let rows = ledger::entries(&mut conn, &row.name, user_id, project_id, page.before, page.fetch_limit()).await?;
    let rows: Vec<Entry> = rows.into_iter().map(|r| Entry::from_row(r, false, true)).collect();
    Ok(Page::from_rows(rows, page, |e| e.id))
}

/// One user's balance in every ledger of the workspace (the user's page).
#[derive(Debug, Serialize)]
pub struct UserLedgerBalance {
    pub ledger: String,
    pub project_id: Option<Uuid>,
    pub unit: String,
    pub balance: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

pub async fn user_balances(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    user_id: Uuid,
) -> AppResult<Vec<UserLedgerBalance>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceBillingDataRead)?;
    ensure_ledger(state)?;
    balances_of_user(state, workspace_id, user_id, None, ledger::Money::Real).await
}

/// `for_project`: only the ledgers that project may read (the server API).
pub async fn balances_of_user(
    state: &AppState,
    workspace_id: Uuid,
    user_id: Uuid,
    for_project: Option<Uuid>,
    money: ledger::Money,
) -> AppResult<Vec<UserLedgerBalance>> {
    let ledgers = repo::ledgers::list(&state.db, workspace_id).await?;
    if ledgers.is_empty() {
        return Ok(Vec::new());
    }
    let rows = ledger::user_balances(&mut connect(state, workspace_id).await?, user_id, for_project, money).await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let def = ledgers.iter().find(|l| l.name == row.ledger)?;
            for_project.is_none_or(|project| def.in_scope_of(project)).then(|| UserLedgerBalance {
                ledger: row.ledger,
                project_id: def.project_id,
                unit: def.unit.clone(),
                balance: row.balance,
                updated_at: row.updated_at,
            })
        })
        .collect())
}

/// `Idempotency-Key`: required, 8–100 visible ASCII characters.
pub fn idempotency_key(raw: Option<&str>) -> AppResult<&str> {
    let key = raw.ok_or_else(|| AppError::field("Idempotency-Key", "required"))?;
    if (KEY_MIN..=KEY_MAX).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(key)
    } else {
        Err(AppError::field("Idempotency-Key", "invalid_format"))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct MoveRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// The validated body of a credit, debit or adjustment.
pub struct Move {
    pub user_id: Uuid,
    pub direction: Direction,
    pub amount: i64,
    pub reason: String,
    pub reference: Option<String>,
}

/// `direction`: fixed by the endpoint (`credit`, `debit`), or read from the
/// body (`adjust`). `reason` is required for adjustments.
pub fn validate_move(req: MoveRequest, direction: Option<Direction>, reason_required: bool) -> AppResult<Move> {
    let mut errors = Vec::new();
    let user_id = match req.user_id.as_deref() {
        None => {
            errors.push(FieldError::new("user_id", "required"));
            Uuid::nil()
        }
        Some(raw) => Uuid::try_parse(raw).unwrap_or_else(|_| {
            errors.push(FieldError::new("user_id", "invalid_format"));
            Uuid::nil()
        }),
    };
    let direction = match (direction, req.direction.as_deref()) {
        (Some(direction), _) => direction,
        (None, Some(raw)) => Direction::parse(raw).unwrap_or_else(|| {
            errors.push(FieldError::new("direction", "invalid_value"));
            Direction::Credit
        }),
        (None, None) => {
            errors.push(FieldError::new("direction", "required"));
            Direction::Credit
        }
    };
    let amount = match req.amount {
        None => {
            errors.push(FieldError::new("amount", "required"));
            0
        }
        Some(amount) if !is_money(amount) => {
            errors.push(FieldError::new("amount", "out_of_range"));
            0
        }
        Some(amount) => amount,
    };
    let reason = req.reason.unwrap_or_default().trim().to_owned();
    if reason.is_empty() && reason_required {
        errors.push(FieldError::new("reason", "required"));
    } else if reason.chars().count() > REASON_MAX || reason.chars().any(char::is_control) {
        errors.push(FieldError::new("reason", "too_long"));
    }
    let reference = req.reference.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    if reference.as_ref().is_some_and(|r| r.chars().count() > REFERENCE_MAX || r.chars().any(char::is_control)) {
        errors.push(FieldError::new("reference", "too_long"));
    }
    if errors.is_empty() {
        Ok(Move { user_id, direction, amount, reason, reference })
    } else {
        Err(AppError::validation(errors))
    }
}

/// `POST …/adjust` (LG-04): a credit or debit by a workspace admin; a
/// token's request is held for approval (`ledger.adjust`).
pub async fn adjust(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    name: &str,
    key: Option<&str>,
    req: MoveRequest,
) -> AppResult<Outcome<Entry>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::LedgerAdjust)?;
    ensure_ledger(state)?;
    let key = idempotency_key(key)?;
    let request = req.clone();
    let moved = validate_move(req, None, true)?;
    let def = definition(state, workspace_id, name).await?;
    let Principal::Account(account) = &caller.principal else {
        let detail = format!(
            "{} {} {} to user {}: {}",
            moved.direction.as_str(),
            moved.amount,
            def.unit,
            moved.user_id,
            moved.reason
        );
        let held = Held::LedgerAdjust { ledger: def.name.clone(), idempotency_key: key.to_owned(), request };
        let approval = held::hold(state, caller, workspace_id, def.project_id, held, detail, None).await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    };
    let origin = Origin::Admin(account.name.clone());
    let mut conn = connect(state, workspace_id).await?;
    let outcome = ledger::post(
        &mut conn,
        &Post {
            ledger: &def.name,
            user_id: moved.user_id,
            direction: moved.direction,
            amount: moved.amount,
            floor: Some(def.floor()),
            origin: &origin,
            idempotency_key: key,
            reason: &moved.reason,
            reference: None,
            payment_id: None,
            emit: true,
            named_in: None,
            money: ledger::Money::Real,
        },
    )
    .await?;
    drop(conn);
    let replayed = outcome.replayed();
    let row = outcome.into_row();
    if !replayed {
        let audit = AuditCtx::from_caller(caller);
        repo::audit::insert(
            &state.db,
            &audit
                .event(Some(workspace_id), "ledger.adjusted")
                .resource(Resource::new("ledger", def.id, &def.name))
                .meta(json!({ "entry_id": row.id, "user_id": row.user_id, "direction": row.direction,
                        "amount": row.amount, "balance_after": row.balance_after, "reason": row.reason })),
        )
        .await?;
        billing::touch_entries(state, workspace_id).await;
        billing::jobs::relay_soon(state, workspace_id);
    }
    Ok(Outcome::Applied(Entry::from_row(row, replayed, true)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_keys_and_cursors() {
        for ok in ["a", "ai_credits", "x2", &"a".repeat(30)] {
            assert!(is_ledger_name(ok), "{ok}");
        }
        for bad in ["", "1a", "A", "a-b", "a b", &"a".repeat(31)] {
            assert!(!is_ledger_name(bad), "{bad}");
        }
        assert!(idempotency_key(None).is_err());
        assert!(idempotency_key(Some("short")).is_err());
        assert!(idempotency_key(Some("has space in it")).is_err());
        assert!(idempotency_key(Some(&"k".repeat(101))).is_err());
        assert_eq!(idempotency_key(Some("job-0001")).ok(), Some("job-0001"));
        let user = Uuid::from_u128(5);
        assert_eq!(decode_balance_cursor(&encode_balance_cursor(-42, user)), Some((-42, user)));
        assert_eq!(decode_balance_cursor("%%%"), None);
    }

    #[test]
    fn floors() {
        let mut errors = Vec::new();
        assert_eq!(floor_fields(false, None, &mut errors), 0);
        assert_eq!(floor_fields(true, Some(-500), &mut errors), -500);
        assert_eq!(floor_fields(true, None, &mut errors), i64::MIN);
        assert!(errors.is_empty());
        floor_fields(false, Some(-1), &mut errors);
        floor_fields(true, Some(1), &mut errors);
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn moves_are_validated() {
        let ok = MoveRequest {
            user_id: Some(Uuid::from_u128(1).to_string()),
            direction: Some("debit".into()),
            amount: Some(5),
            reason: Some(" summary ".into()),
            reference: Some("".into()),
        };
        let moved = validate_move(ok, None, true).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (moved.direction, moved.amount, moved.reason.as_str(), moved.reference),
            (Direction::Debit, 5, "summary", None)
        );
        for bad in [
            MoveRequest { amount: Some(0), ..Default::default() },
            MoveRequest { amount: Some(-3), ..Default::default() },
            MoveRequest { amount: Some(1_000_000_000_000), ..Default::default() },
        ] {
            assert!(validate_move(bad, Some(Direction::Debit), false).is_err());
        }
    }
}
