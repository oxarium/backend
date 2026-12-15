//! A project's billing settings: currency, reference prefix, what the
//! receipt says about the seller.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::billing::ensure_ready;
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::billing::{PREFIX_CONSTRAINT, SettingsRow};
use crate::repo::projects::ProjectRow;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

/// `BillingSettings` of the contract.
#[derive(Debug, Serialize)]
pub struct Settings {
    pub project_id: Uuid,
    pub locked: bool,
    pub currency: String,
    pub reference_prefix: String,
    pub legal_name: Option<String>,
    pub legal_address: Option<String>,
    pub receipt_footer: Option<String>,
    pub allow_test_in_production: bool,
}

impl From<SettingsRow> for Settings {
    fn from(row: SettingsRow) -> Self {
        Self {
            project_id: row.project_id,
            locked: row.locked,
            currency: row.currency,
            reference_prefix: row.reference_prefix,
            legal_name: row.legal_name,
            legal_address: row.legal_address,
            receipt_footer: row.receipt_footer,
            allow_test_in_production: row.allow_test_in_production,
        }
    }
}

/// Prefixes to try for a project: the letters of its slug, then the same
/// with a letter appended (`ACME`, `ACMEA`, `ACMEB`, …), then random ones.
fn prefix_candidates(slug: &str) -> Vec<String> {
    let mut letters: String = slug.chars().filter(char::is_ascii_alphabetic).map(|c| c.to_ascii_uppercase()).collect();
    letters.truncate(5);
    while letters.len() < 2 {
        letters.push('X');
    }
    let mut out = vec![letters.clone()];
    let stem: String = letters.chars().take(5).collect();
    out.extend(('A'..='Z').map(|c| format!("{stem}{c}")));
    out
}

/// The project's settings, created with defaults on first use.
pub async fn ensure(state: &AppState, project: &ProjectRow) -> AppResult<SettingsRow> {
    if let Some(row) = repo::billing::settings(&state.db, project.id).await? {
        return Ok(row);
    }
    // The random half of a UUIDv7.
    let random = (0..20)
        .map(|_| Uuid::now_v7().as_bytes().iter().skip(10).map(|b| char::from(b'A' + b % 26)).collect::<String>());
    for prefix in prefix_candidates(&project.slug).into_iter().chain(random) {
        if let Some(row) = repo::billing::insert_settings(&state.db, project.workspace_id, project.id, &prefix).await? {
            return Ok(row);
        }
        // The prefix is taken, or another request created the row.
        if let Some(row) = repo::billing::settings(&state.db, project.id).await? {
            return Ok(row);
        }
    }
    Err(AppError::internal("no free payment reference prefix"))
}

pub async fn get(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Settings> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingRead, project.id)?;
    ensure_ready(state)?;
    Ok(ensure(state, &project).await?.into())
}

/// Absent (keep), `null` (clear) or a value.
fn nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Debug, Default, Deserialize)]
pub struct SettingsUpdate {
    pub currency: Option<String>,
    pub reference_prefix: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub legal_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    pub legal_address: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    pub receipt_footer: Option<Option<String>>,
    pub allow_test_in_production: Option<bool>,
}

fn text(field: &str, value: Option<String>, max: usize, errors: &mut Vec<FieldError>) -> Option<String> {
    let value = value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())?;
    if value.chars().count() > max || value.chars().any(|c| c.is_control() && c != '\n') {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    Some(value)
}

pub async fn update(state: &AppState, caller: &Caller, project_id: Uuid, req: SettingsUpdate) -> AppResult<Settings> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::BillingAdmin, project.id)?;
    ensure_ready(state)?;
    let mut row = ensure(state, &project).await?;
    let mut errors = Vec::new();
    let mut frozen = false;
    if let Some(currency) = req.currency {
        // IDR, or USD (platform-billing.md "Currencies"): USD is collected by the manual
        // provider (and Stripe); the Midtrans and Xendit adapters charge Rupiah only.
        if currency != "IDR" && currency != "USD" {
            errors.push(FieldError::new("currency", "invalid_value"));
        }
        frozen |= row.locked && currency != row.currency;
        row.currency = currency;
    }
    if let Some(prefix) = req.reference_prefix {
        if !((2..=6).contains(&prefix.len()) && prefix.bytes().all(|b| b.is_ascii_uppercase())) {
            errors.push(FieldError::new("reference_prefix", "invalid_format"));
        }
        frozen |= row.locked && prefix != row.reference_prefix;
        row.reference_prefix = prefix;
    }
    if let Some(value) = req.legal_name {
        row.legal_name = text("legal_name", value, 120, &mut errors);
    }
    if let Some(value) = req.legal_address {
        row.legal_address = text("legal_address", value, 300, &mut errors);
    }
    if let Some(value) = req.receipt_footer {
        row.receipt_footer = text("receipt_footer", value, 300, &mut errors);
    }
    if let Some(value) = req.allow_test_in_production {
        row.allow_test_in_production = value;
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    if frozen {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "The project has payments: its currency and reference prefix can no longer change.",
        ));
    }
    let mut tx = state.db.begin().await?;
    let saved = match repo::billing::update_settings(&mut *tx, &row).await {
        Ok(saved) => saved,
        Err(err) if unique_violation(&err) == Some(PREFIX_CONSTRAINT) => {
            return Err(AppError::field("reference_prefix", "taken"));
        }
        Err(err) => return Err(err.into()),
    };
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "billing.settings_updated")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "currency": saved.currency, "reference_prefix": saved.reference_prefix,
                          "allow_test_in_production": saved.allow_test_in_production })),
    )
    .await?;
    tx.commit().await?;
    Ok(saved.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_come_from_the_slug() {
        let c = prefix_candidates("acme-shop-2");
        assert_eq!((c[0].as_str(), c[1].as_str(), c.len()), ("ACMES", "ACMESA", 27));
        assert_eq!(prefix_candidates("7")[0], "XX");
        assert_eq!(prefix_candidates("a1")[0], "AX");
        for p in prefix_candidates("my-app") {
            assert!((2..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_uppercase()), "{p}");
        }
    }
}
