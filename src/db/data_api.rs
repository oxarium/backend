//! What the control plane reads from a project database for the Data API (docs/data-api.md
//! section 2), as `readonly` through a router's `control` listener, like the schema browser.

use std::time::Duration;

use crate::db::console;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// Tables with row level security in every schema of the project (not Postgres's own, not the
/// platform's): `rls_tables` of the object list, and what the first switch-on asks about.
const RLS_TABLES_SQL: &str = "SELECT count(*)::text FROM pg_catalog.pg_class c \
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND n.nspname !~ '^pg_' \
       AND n.nspname NOT IN ('information_schema', '_platform')";

/// How many tables of the database have row level security (`409 database_not_ready` when it
/// does not answer in time).
pub async fn rls_tables(state: &AppState, db_ref: &str) -> AppResult<i64> {
    let work = async {
        let mut conn = console::open(state, db_ref, "readonly").await?;
        let result = conn.run(&[RLS_TABLES_SQL], 0, 1, 1024).await.map_err(console::map_error)?;
        conn.close().await;
        result
            .rows
            .first()
            .and_then(|r| r.first().cloned().flatten())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| AppError::database_not_ready("The database did not answer."))
    };
    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The database did not answer in time.")))
}
