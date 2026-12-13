//! Billing configuration in the control-plane database (billing.md "Where
//! things are stored").

use sqlx::PgExecutor;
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
