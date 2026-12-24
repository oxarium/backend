//! Two servers that both think they are the one (self-host.md "Getting a server back"): an
//! installation has an id and an epoch; `recover` raises the epoch and writes it to the bucket.
//! A server that finds a later epoch there is superseded: it stops its platform backups (run.rs)
//! and its databases' WAL archiving and base backups (db/storage.rs), and tells its admins (an
//! audit event, and a failed backup every 10 minutes for the alert).

use serde_json::json;
use sqlx::PgConnection;

use crate::pool::Db;
use crate::repo;
use crate::service::AuditCtx;

/// Whether this installation was recovered on another server: its databases then archive
/// nothing and make no base backups (their specs have no `backup`).
pub async fn superseded(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    let found: Option<bool> =
        sqlx::query_scalar("SELECT superseded_at IS NOT NULL FROM platform_installation").fetch_optional(conn).await?;
    Ok(found.unwrap_or(false))
}

/// Records that the bucket names a later epoch (`theirs`): once, with an audit event.
pub async fn mark_superseded(db: &Db, theirs: i64) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    let ours: Option<i64> = sqlx::query_scalar(
        "UPDATE platform_installation SET superseded_at = now(), superseded_epoch = $1 \
         WHERE superseded_at IS NULL RETURNING epoch",
    )
    .bind(theirs)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(ours) = ours {
        let ctx = AuditCtx::system();
        repo::audit::insert(
            &mut *tx,
            &ctx.event(None, "platform.superseded").meta(json!({ "epoch": ours, "bucket_epoch": theirs })),
        )
        .await?;
    }
    tx.commit().await
}
