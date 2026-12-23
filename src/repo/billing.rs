//! Billing configuration in the control-plane database (billing.md "Where
//! things are stored").

use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// The workspace has ledger entries now (the nightly check's worklist).
pub async fn touch_entries(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO billing_workspaces (workspace_id, entries_at) VALUES ($1, now()) \
         ON CONFLICT (workspace_id) DO UPDATE SET entries_at = now()",
    )
    .bind(workspace_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Notes that the workspace has payments that can still change (opened in
/// the last 75 h: 72 h of review after a proof, and a margin).
pub async fn touch_open(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO billing_workspaces (workspace_id, open_until) VALUES ($1, now() + interval '75 hours') \
         ON CONFLICT (workspace_id) DO UPDATE SET open_until = EXCLUDED.open_until",
    )
    .bind(workspace_id)
    .execute(db)
    .await?;
    Ok(())
}

/// Notes that the workspace has subscriptions for the timer to watch (a
/// year and its grace ahead; every payment of one renews the note).
pub async fn touch_subscriptions(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO billing_workspaces (workspace_id, subscriptions_until) VALUES ($1, now() + interval '400 days') \
         ON CONFLICT (workspace_id) DO UPDATE SET subscriptions_until = EXCLUDED.subscriptions_until",
    )
    .bind(workspace_id)
    .execute(db)
    .await?;
    Ok(())
}

/// Workspaces with open payments not reconciled in the last five
/// minutes, claimed for this replica.
pub async fn claim_reconciliation(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE billing_workspaces SET reconciled_at = now() \
          WHERE workspace_id IN (SELECT workspace_id FROM billing_workspaces \
                                  WHERE open_until > now() \
                                    AND (reconciled_at IS NULL OR reconciled_at < now() - interval '5 minutes') \
                                  ORDER BY reconciled_at NULLS FIRST LIMIT $1 FOR UPDATE SKIP LOCKED) \
         RETURNING workspace_id",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Workspaces with billing activity lately (payments, subscriptions or
/// ledger entries): the ones whose outbox may hold events.
pub async fn active_workspaces(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT workspace_id FROM billing_workspaces \
          WHERE open_until > now() - interval '1 day' OR subscriptions_until > now() \
             OR entries_at > now() - interval '1 hour' \
          ORDER BY workspace_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// (environment, project) of every production environment of the workspace.
pub async fn workspace_environments(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    // Ledger events without an environment are of real money: production's
    // endpoints hear of them, never a preview's (billing.md).
    sqlx::query_as("SELECT id, project_id FROM environments WHERE workspace_id = $1 AND kind = 'production'")
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

/// The project's production environment (`None`: none, which a payment's
/// money then reads as a preview's).
pub async fn production_environment(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND kind = 'production'")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// A payment's money ([`crate::billing::ledger::Money::of_payment`]): a
/// live payment's is real, a test payment's by its environment.
pub async fn money_of_payment(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
    mode: crate::billing::model::Mode,
) -> Result<crate::billing::ledger::Money, sqlx::Error> {
    if mode == crate::billing::model::Mode::Live {
        return Ok(crate::billing::ledger::Money::Real);
    }
    let production = production_environment(db, project_id).await?;
    Ok(crate::billing::ledger::Money::of_payment(project_id, environment_id, production))
}

/// Projects of the workspace that have a preview now.
pub async fn projects_with_previews(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT project_id FROM environments WHERE workspace_id = $1 AND kind <> 'production'")
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

/// Workspaces whose subscriptions the timer watches.
pub async fn subscription_workspaces(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT workspace_id FROM billing_workspaces WHERE subscriptions_until > now() ORDER BY workspace_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Workspaces with ledger entries since their last integrity check (at
/// most one check a day each), claimed for this replica.
pub async fn claim_integrity(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE billing_workspaces SET integrity_at = now() \
          WHERE workspace_id IN (SELECT workspace_id FROM billing_workspaces \
                                  WHERE entries_at IS NOT NULL \
                                    AND (integrity_at IS NULL \
                                         OR (integrity_at < entries_at AND integrity_at < now() - interval '1 day')) \
                                  ORDER BY integrity_at NULLS FIRST LIMIT $1 FOR UPDATE SKIP LOCKED) \
         RETURNING workspace_id",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Workspaces with payments whose volume was not copied in the last hour,
/// claimed for this replica.
pub async fn claim_metering(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE billing_workspaces SET metered_at = now() \
          WHERE workspace_id IN (SELECT workspace_id FROM billing_workspaces \
                                  WHERE open_until > now() - interval '4 days' \
                                    AND (metered_at IS NULL OR metered_at < now() - interval '1 hour') \
                                  ORDER BY metered_at NULLS FIRST LIMIT $1 FOR UPDATE SKIP LOCKED) \
         RETURNING workspace_id",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

pub struct VolumeRow<'a> {
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// `YYYY-MM-DD`.
    pub day: &'a str,
    pub mode: &'a str,
    pub currency: &'a str,
    pub paid_amount: i64,
    pub paid_count: i64,
    pub refunded_amount: i64,
}

/// Replaces one day's volume of an environment.
pub async fn put_volume(db: impl PgExecutor<'_>, v: &VolumeRow<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO billing_volume_daily (workspace_id, project_id, environment_id, day, mode, currency, \
                                           paid_amount, paid_count, refunded_amount) \
         VALUES ($1, $2, $3, $4::date, $5, $6, $7, $8, $9) \
         ON CONFLICT (workspace_id, environment_id, day, currency, mode) DO UPDATE \
            SET paid_amount = EXCLUDED.paid_amount, paid_count = EXCLUDED.paid_count, \
                refunded_amount = EXCLUDED.refunded_amount, updated_at = now()",
    )
    .bind(v.workspace_id)
    .bind(v.project_id)
    .bind(v.environment_id)
    .bind(v.day)
    .bind(v.mode)
    .bind(v.currency)
    .bind(v.paid_amount)
    .bind(v.paid_count)
    .bind(v.refunded_amount)
    .execute(db)
    .await?;
    Ok(())
}

/// The key of a live top-up product that credits the ledger `name`.
pub async fn product_crediting_ledger(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    name: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT key FROM products WHERE workspace_id = $1 AND ledger = $2 AND archived_at IS NULL LIMIT 1",
    )
    .bind(workspace_id)
    .bind(name)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------ connections

/// A payment connection. The sealed credentials never leave the service.
#[derive(Clone, Debug, FromRow)]
pub struct ConnectionRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Option<Uuid>,
    pub provider: String,
    pub mode: String,
    pub methods: Vec<String>,
    pub enabled: bool,
    pub status: String,
    pub status_message: Option<String>,
    pub bank_name: Option<String>,
    pub bank_account_number: Option<String>,
    pub bank_account_holder: Option<String>,
    pub credentials_key_id: Option<String>,
    pub credentials_sealed: Option<Vec<u8>>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

macro_rules! connection_columns {
    () => {
        "id, workspace_id, project_id, provider, mode, methods, enabled, status, status_message, bank_name, \
         bank_account_number, bank_account_holder, credentials_key_id, credentials_sealed, created_at, updated_at"
    };
}

/// The workspace's defaults (`project_id` NULL) or a project's own, in the
/// order that decides between two serving the same method.
pub async fn connections(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
) -> Result<Vec<ConnectionRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        connection_columns!(),
        " FROM billing_connections WHERE workspace_id = $1 AND project_id IS NOT DISTINCT FROM $2 \
          ORDER BY created_at, id"
    ))
    .bind(workspace_id)
    .bind(project_id)
    .fetch_all(db)
    .await
}

pub async fn connection(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ConnectionRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", connection_columns!(), " FROM billing_connections WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// The connection of a scope for (provider, mode), locked.
pub async fn lock_connection(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    provider: &str,
    mode: &str,
) -> Result<Option<ConnectionRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        connection_columns!(),
        " FROM billing_connections WHERE workspace_id = $1 AND project_id IS NOT DISTINCT FROM $2 \
            AND provider = $3 AND mode = $4 FOR UPDATE"
    ))
    .bind(workspace_id)
    .bind(project_id)
    .bind(provider)
    .bind(mode)
    .fetch_optional(db)
    .await
}

pub struct ConnectionWrite<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Option<Uuid>,
    pub provider: &'a str,
    pub mode: &'a str,
    pub methods: &'a [String],
    pub enabled: bool,
    pub bank: Option<(&'a str, &'a str, &'a str)>,
    pub credentials: Option<(&'a str, &'a [u8])>,
}

/// Inserts the connection, or replaces the one with this id.
pub async fn put_connection(db: impl PgExecutor<'_>, c: &ConnectionWrite<'_>) -> Result<ConnectionRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO billing_connections (id, workspace_id, project_id, provider, mode, methods, enabled, bank_name, \
                                          bank_account_number, bank_account_holder, credentials_key_id, \
                                          credentials_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT (id) DO UPDATE SET methods = EXCLUDED.methods, enabled = EXCLUDED.enabled, \
             bank_name = EXCLUDED.bank_name, bank_account_number = EXCLUDED.bank_account_number, \
             bank_account_holder = EXCLUDED.bank_account_holder, \
             credentials_key_id = EXCLUDED.credentials_key_id, credentials_sealed = EXCLUDED.credentials_sealed, \
             status = 'connected', status_message = NULL, updated_at = now() \
         RETURNING ",
        connection_columns!()
    ))
    .bind(c.id)
    .bind(c.workspace_id)
    .bind(c.project_id)
    .bind(c.provider)
    .bind(c.mode)
    .bind(c.methods)
    .bind(c.enabled)
    .bind(c.bank.map(|b| b.0))
    .bind(c.bank.map(|b| b.1))
    .bind(c.bank.map(|b| b.2))
    .bind(c.credentials.map(|s| s.0))
    .bind(c.credentials.map(|s| s.1))
    .fetch_one(db)
    .await
}

pub async fn delete_connection(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM billing_connections WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// What the provider said about the credentials on the last call.
pub async fn set_connection_status(
    db: impl PgExecutor<'_>,
    id: Uuid,
    status: &str,
    message: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE billing_connections SET status = $2, status_message = $3 \
          WHERE id = $1 AND (status, status_message) IS DISTINCT FROM ($2, $3)",
    )
    .bind(id)
    .bind(status)
    .bind(message)
    .execute(db)
    .await
    .map(|_| ())
}

// --------------------------------------------------------------- settings

#[derive(Clone, Debug, FromRow)]
pub struct SettingsRow {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub currency: String,
    pub reference_prefix: String,
    pub legal_name: Option<String>,
    pub legal_address: Option<String>,
    pub receipt_footer: Option<String>,
    pub allow_test_in_production: bool,
    pub locked: bool,
}

pub const PREFIX_CONSTRAINT: &str = "billing_settings_prefix_key";

macro_rules! settings_columns {
    () => {
        "project_id, workspace_id, currency, reference_prefix, legal_name, legal_address, receipt_footer, \
         allow_test_in_production, locked"
    };
}

pub async fn settings(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<SettingsRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", settings_columns!(), " FROM billing_settings WHERE project_id = $1"))
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// The project's first settings row; `None` when `prefix` is taken in the
/// workspace (or the row appeared meanwhile: read again).
pub async fn insert_settings(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Uuid,
    prefix: &str,
) -> Result<Option<SettingsRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO billing_settings (project_id, workspace_id, reference_prefix) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING RETURNING ",
        settings_columns!()
    ))
    .bind(project_id)
    .bind(workspace_id)
    .bind(prefix)
    .fetch_optional(db)
    .await
}

pub async fn update_settings(db: impl PgExecutor<'_>, row: &SettingsRow) -> Result<SettingsRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "UPDATE billing_settings SET currency = $2, reference_prefix = $3, legal_name = $4, legal_address = $5, \
                receipt_footer = $6, allow_test_in_production = $7, updated_at = now() \
          WHERE project_id = $1 RETURNING ",
        settings_columns!()
    ))
    .bind(row.project_id)
    .bind(&row.currency)
    .bind(&row.reference_prefix)
    .bind(&row.legal_name)
    .bind(&row.legal_address)
    .bind(&row.receipt_footer)
    .bind(row.allow_test_in_production)
    .fetch_one(db)
    .await
}

/// The project has a payment now: currency and prefix are final.
pub async fn lock_settings(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE billing_settings SET locked = true WHERE project_id = $1 AND NOT locked")
        .bind(project_id)
        .execute(db)
        .await
        .map(|_| ())
}

// --------------------------------------------------------------- products

#[derive(Clone, Debug, FromRow)]
pub struct ProductRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub key: String,
    pub name: String,
    pub description: Option<String>,
    pub kind: String,
    pub active: bool,
    pub archived_at: Option<OffsetDateTime>,
    pub entitlement: Option<String>,
    pub access_days: Option<i32>,
    pub grace_days: i32,
    pub ledger: Option<String>,
    pub price_version: i32,
    pub amount: Option<i64>,
    pub interval: Option<String>,
    pub credit: Option<i64>,
    pub rate_micros: Option<i64>,
    pub min_amount: Option<i64>,
    pub max_amount: Option<i64>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

pub const PRODUCT_KEY_CONSTRAINT: &str = "products_project_key";
pub const MAX_PRODUCTS: i64 = 100;

macro_rules! product_columns {
    () => {
        "id, workspace_id, project_id, key, name, description, kind, active, archived_at, entitlement, access_days, \
         grace_days, ledger, price_version, amount, interval, credit, rate_micros, min_amount, max_amount, \
         created_at, updated_at"
    };
}

pub async fn products(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    active: Option<bool>,
) -> Result<Vec<ProductRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        product_columns!(),
        " FROM products WHERE project_id = $1 AND archived_at IS NULL AND ($2::boolean IS NULL OR active = $2) \
          ORDER BY id"
    ))
    .bind(project_id)
    .bind(active)
    .fetch_all(db)
    .await
}

pub async fn count_products(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM products WHERE project_id = $1 AND archived_at IS NULL")
        .bind(project_id)
        .fetch_one(db)
        .await
}

pub async fn product(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ProductRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", product_columns!(), " FROM products WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn lock_product(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ProductRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", product_columns!(), " FROM products WHERE id = $1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// A live product of the project by its key (checkout).
pub async fn product_by_key(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    key: &str,
) -> Result<Option<ProductRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        product_columns!(),
        " FROM products WHERE project_id = $1 AND key = $2 AND archived_at IS NULL"
    ))
    .bind(project_id)
    .bind(key)
    .fetch_optional(db)
    .await
}

/// Writes every column of `p` (insert, or update by id) and returns the row.
pub async fn put_product(db: impl PgExecutor<'_>, p: &ProductRow) -> Result<ProductRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO products (id, workspace_id, project_id, key, name, description, kind, active, entitlement, \
                               access_days, grace_days, ledger, price_version, amount, interval, credit, \
                               rate_micros, min_amount, max_amount) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) \
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description, \
             active = EXCLUDED.active, entitlement = EXCLUDED.entitlement, access_days = EXCLUDED.access_days, \
             grace_days = EXCLUDED.grace_days, price_version = EXCLUDED.price_version, amount = EXCLUDED.amount, \
             interval = EXCLUDED.interval, credit = EXCLUDED.credit, rate_micros = EXCLUDED.rate_micros, \
             min_amount = EXCLUDED.min_amount, max_amount = EXCLUDED.max_amount, updated_at = now() \
         RETURNING ",
        product_columns!()
    ))
    .bind(p.id)
    .bind(p.workspace_id)
    .bind(p.project_id)
    .bind(&p.key)
    .bind(&p.name)
    .bind(&p.description)
    .bind(&p.kind)
    .bind(p.active)
    .bind(&p.entitlement)
    .bind(p.access_days)
    .bind(p.grace_days)
    .bind(&p.ledger)
    .bind(p.price_version)
    .bind(p.amount)
    .bind(&p.interval)
    .bind(p.credit)
    .bind(p.rate_micros)
    .bind(p.min_amount)
    .bind(p.max_amount)
    .fetch_one(db)
    .await
}

/// Keeps the product's current price as a version of its history.
pub async fn insert_price(db: impl PgExecutor<'_>, p: &ProductRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO product_prices (product_id, version, amount, interval, credit, rate_micros, min_amount, \
                                     max_amount) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(p.id)
    .bind(p.price_version)
    .bind(p.amount)
    .bind(&p.interval)
    .bind(p.credit)
    .bind(p.rate_micros)
    .bind(p.min_amount)
    .bind(p.max_amount)
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(Clone, Debug, FromRow)]
pub struct PriceRow {
    pub version: i32,
    pub amount: Option<i64>,
    pub interval: Option<String>,
    pub credit: Option<i64>,
    pub rate_micros: Option<i64>,
    pub min_amount: Option<i64>,
    pub max_amount: Option<i64>,
    pub created_at: OffsetDateTime,
}

pub async fn prices(db: impl PgExecutor<'_>, product_id: Uuid) -> Result<Vec<PriceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT version, amount, interval, credit, rate_micros, min_amount, max_amount, created_at \
           FROM product_prices WHERE product_id = $1 ORDER BY version DESC LIMIT 200",
    )
    .bind(product_id)
    .fetch_all(db)
    .await
}

pub async fn delete_product(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM products WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

pub async fn archive_product(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE products SET archived_at = now(), active = false, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}
