//! Invoices of prepaid platform payments (platform-billing.md "Prepaid plans"): issued with the
//! payment, numbered per month, printable, mailed to the owners.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::WIB;
use super::prepaid::{escape, money};
use super::service::Invoice;
use crate::error::{AppError, AppResult};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Serializes invoice numbering: one gapless sequence per month for every kind of invoice.
const NUMBER_LOCK: i64 = 0x706c_6174_0002;

/// A seller or a customer as an invoice names them.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Party {
    pub name: String,
    pub address: Option<String>,
    pub tax_id: Option<String>,
}

/// `GET/PUT /v1/workspaces/{id}/invoice-details`.
#[derive(Debug, Default, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct InvoiceDetails {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub tax_id: Option<String>,
}

/// The next number of `month` (`YYYY-MM`): `OXA-YYYY-MM-NNNNNN`. Holds a lock to the end of
/// `tx`, so two issuers never take the same number.
pub(crate) async fn number(tx: &mut Transaction<'_, Postgres>, month: &str) -> Result<String, sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(NUMBER_LOCK).execute(&mut **tx).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_invoices WHERE month = $1")
        .bind(month)
        .fetch_one(&mut **tx)
        .await?;
    Ok(format!("OXA-{month}-{:06}", count + 1))
}

/// What a paid platform payment bought, as its invoice's single line.
pub(crate) struct Line {
    pub kind: &'static str,
    pub plan: Option<String>,
    pub description: String,
}

/// Issues the paid invoice of a platform payment in `tx` (the one that applies or credits it);
/// a payment already invoiced is left alone. The id, to mail it once `tx` is committed.
pub(crate) async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    payment_id: Uuid,
    workspace_id: Uuid,
    amount: i64,
    currency: &str,
    line: Line,
) -> AppResult<Option<Uuid>> {
    let now = OffsetDateTime::now_utc();
    let local = now.to_offset(WIB);
    let month = format!("{:04}-{:02}", local.year(), u8::from(local.month()));
    let (workspace_name, details): (String, InvoiceDetails) = {
        let row: (String, Option<String>, Option<String>, Option<String>) =
            sqlx::query_as("SELECT name, invoice_name, invoice_address, invoice_tax_id FROM workspaces WHERE id = $1")
                .bind(workspace_id)
                .fetch_one(&mut **tx)
                .await?;
        (row.0, InvoiceDetails { name: row.1, address: row.2, tax_id: row.3 })
    };
    let customer = Party {
        name: details.name.unwrap_or_else(|| workspace_name.clone()),
        address: details.address,
        tax_id: details.tax_id,
    };
    let idr = super::prepaid::idr(amount, currency);
    let mut item = json!({
        "kind": line.kind,
        "description": line.description,
        "quantity": 1,
        "unit_price": amount,
        "amount": amount,
        "amount_idr": idr,
    });
    if let Some(plan) = &line.plan {
        item["plan"] = json!(plan);
    }
    let number = number(tx, &month).await?;
    let id = Uuid::now_v7();
    let inserted = sqlx::query(
        "INSERT INTO platform_invoices (id, workspace_id, workspace_name, number, month, status, currency, total, \
             total_idr, payment_id, seller, customer, lines, paid_at) \
         VALUES ($1, $2, $3, $4, $5, 'paid', $6, $7, $8, $9, $10, $11, $12, now()) \
         ON CONFLICT (payment_id) DO NOTHING",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(&workspace_name)
    .bind(&number)
    .bind(&month)
    .bind(currency)
    .bind(amount)
    .bind(idr)
    .bind(payment_id)
    .bind(json!(state.config.platform.seller))
    .bind(json!(customer))
    .bind(json!([item]))
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(None);
    }
    repo::audit::insert(
        &mut **tx,
        &AuditCtx::system()
            .event(Some(workspace_id), "platform.invoice_issued")
            .resource(Resource::new("platform_invoice", id, &number))
            .meta(json!({ "payment_id": payment_id, "total": amount, "currency": currency })),
    )
    .await?;
    Ok(Some(id))
}

/// Mails an issued invoice to its workspace's owners. Never fails.
pub(crate) async fn mail(state: &AppState, id: Uuid) {
    let invoice = match super::service::invoice_row(&state.db, id).await {
        Ok(invoice) => invoice,
        Err(err) => {
            tracing::warn!(error = ?err, invoice_id = %id, "invoice mail: invoice not read");
            return;
        }
    };
    let customer = party(&invoice.customer).map(|p| p.name).unwrap_or_default();
    let subject = format!("Invoice {} for {customer}", invoice.number);
    let text = format!(
        "Invoice {} from {}: {}, paid. Thank you.\n\nThe invoice is in this mail; print it or save it as PDF from your mail app.",
        invoice.number,
        state.config.platform.seller.name,
        money(invoice.total, &invoice.currency),
    );
    super::prepaid::mail_html_to_owners(state, invoice.workspace_id, &subject, &text, &render(&invoice)).await;
}

/// `GET /v1/platform-invoices/{id}/print`: the same access as the JSON.
pub async fn print(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<String> {
    Ok(render(&super::service::invoice(state, caller, id).await?))
}

fn party(value: &Option<Value>) -> Option<Party> {
    value.clone().and_then(|v| serde_json::from_value(v).ok())
}

fn date(at: OffsetDateTime) -> String {
    super::prepaid::invoice_day(at)
}

/// The printable page: inline styles, no scripts, nothing fetched.
pub fn render(invoice: &Invoice) -> String {
    let block = |title: &str, p: &Option<Value>| {
        let Some(p) = party(p) else { return String::new() };
        let mut html = format!("<div class=\"party\"><h2>{title}</h2><strong>{}</strong>", escape(&p.name));
        if let Some(address) = &p.address {
            for line in address.lines() {
                html.push_str(&format!("<br>{}", escape(line)));
            }
        }
        if let Some(tax_id) = &p.tax_id {
            html.push_str(&format!("<br>Tax ID: {}", escape(tax_id)));
        }
        html + "</div>"
    };
    // Monthly invoices predate `amount`: their lines carry Rupiah only.
    let lines = invoice.lines.as_array().cloned().unwrap_or_default();
    let rows: String = lines
        .iter()
        .map(|l| {
            let amount = l["amount"].as_i64().or_else(|| l["amount_idr"].as_i64()).unwrap_or(0);
            format!(
                "<tr><td>{}</td><td class=\"num\">{}</td></tr>",
                escape(l["description"].as_str().unwrap_or("")),
                escape(&money(amount, &invoice.currency))
            )
        })
        .collect();
    let status = match invoice.status.as_str() {
        "paid" => format!("Paid {}", invoice.paid_at.map(date).unwrap_or_default()),
        "void" => "Void".to_owned(),
        _ => "Open".to_owned(),
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Invoice {number}</title>\
<style>body{{font-family:system-ui,sans-serif;color:#111;max-width:720px;margin:32px auto;padding:0 16px}}\
h1{{font-size:24px;margin:0}}h2{{font-size:12px;text-transform:uppercase;color:#666;margin:0 0 4px}}\
.meta{{color:#444;margin:4px 0 24px}}.parties{{display:flex;gap:48px;margin-bottom:24px}}\
table{{width:100%;border-collapse:collapse}}td,th{{padding:8px 0;border-bottom:1px solid #ddd;text-align:left}}\
.num{{text-align:right;white-space:nowrap}}tfoot td{{font-weight:600;border-bottom:none}}\
@media print{{body{{margin:0}}}}</style></head><body>\
<h1>Invoice {number}</h1><p class=\"meta\">Issued {issued} &middot; {status}</p>\
<div class=\"parties\">{seller}{customer}</div>\
<table><thead><tr><th>Description</th><th class=\"num\">Amount</th></tr></thead><tbody>{rows}</tbody>\
<tfoot><tr><td>Total ({currency})</td><td class=\"num\">{total}</td></tr></tfoot></table>\
<p class=\"meta\">Prices include tax where it applies.</p></body></html>",
        number = escape(&invoice.number),
        issued = date(invoice.issued_at),
        status = escape(&status),
        seller = block("From", &invoice.seller),
        customer = block("Bill to", &invoice.customer),
        currency = escape(&invoice.currency),
        total = escape(&money(invoice.total, &invoice.currency)),
    )
}

/// `GET /v1/workspaces/{id}/invoice-details` (admin+).
pub async fn details(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<InvoiceDetails> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlatformInvoicesRead)?;
    Ok(sqlx::query_as(
        "SELECT invoice_name AS name, invoice_address AS address, invoice_tax_id AS tax_id FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&state.db)
    .await?)
}

/// `PUT /v1/workspaces/{id}/invoice-details` (owner; audited).
pub async fn set_details(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: InvoiceDetails,
) -> AppResult<InvoiceDetails> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanChange)?;
    let clean = |field: &'static str, value: Option<String>, max: usize| -> AppResult<Option<String>> {
        let value = value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        if value.as_deref().is_some_and(|v| v.chars().count() > max) {
            return Err(AppError::field(field, "too_long"));
        }
        if value.as_deref().is_some_and(|v| v.chars().any(|c| c.is_control() && c != '\n')) {
            return Err(AppError::field(field, "invalid_value"));
        }
        Ok(value)
    };
    let details = InvoiceDetails {
        name: clean("name", req.name, 200)?.map(|v| v.replace('\n', " ")),
        address: clean("address", req.address, 500)?,
        tax_id: clean("tax_id", req.tax_id, 50)?.map(|v| v.replace('\n', " ")),
    };
    let mut tx = state.db.begin().await?;
    let name: String = sqlx::query_scalar(
        "UPDATE workspaces SET invoice_name = $2, invoice_address = $3, invoice_tax_id = $4, updated_at = now() \
         WHERE id = $1 RETURNING name",
    )
    .bind(workspace_id)
    .bind(&details.name)
    .bind(&details.address)
    .bind(&details.tax_id)
    .fetch_one(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(workspace_id), "workspace.invoice_details_updated")
            .resource(Resource::new("workspace", workspace_id, &name)),
    )
    .await?;
    tx.commit().await?;
    Ok(details)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_print_view_escapes_what_customers_type() {
        let invoice = Invoice {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            number: "OXA-2026-12-000001".into(),
            month: "2026-12".into(),
            status: "paid".into(),
            currency: "USD".into(),
            total: 2000,
            total_idr: None,
            payment_id: Some(Uuid::nil()),
            seller: Some(json!(Party { name: "Oxarium".into(), address: Some("Jl. A\nJakarta".into()), tax_id: None })),
            customer: Some(json!(Party {
                name: "<script>x</script>".into(),
                address: None,
                tax_id: Some("T-1".into())
            })),
            lines: json!([{ "kind": "plan", "description": "Pro plan", "amount": 2000, "amount_idr": null }]),
            issued_at: OffsetDateTime::UNIX_EPOCH,
            paid_at: Some(OffsetDateTime::UNIX_EPOCH),
            voided_at: None,
            void_reason: None,
        };
        let html = render(&invoice);
        assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"), "{html}");
        assert!(html.contains("US$ 20.00") && html.contains("Jakarta") && html.contains("Tax ID: T-1"), "{html}");
    }
}
