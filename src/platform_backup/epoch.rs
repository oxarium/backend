//! Two servers that both think they are the one (self-host.md "Getting a server back"): an
//! installation has an id and an epoch; `recover` raises the epoch and writes it to the bucket.
//! A server that finds a later epoch there is superseded: it stops its platform backups (run.rs)
//! and its databases' WAL archiving and base backups (here), and tells its admins (an audit
//! event, and a failed backup every 10 minutes for the alert).

use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::effects::Effects;
use crate::error::AppResult;
use crate::pool::Db;
use crate::repo;
use crate::service::AuditCtx;
use crate::state::AppState;

/// Databases respecced per maintenance pass.
const BATCH: i64 = 50;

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

/// Maintenance: a superseded installation's databases get specs without `backup`, so their
/// agents stop archiving and making base backups into what the recovered server now uses.
pub async fn stop_archiving(state: &AppState) {
    let done: AppResult<()> = async {
        {
            let mut conn = state.db.acquire().await?;
            if !superseded(&mut conn).await? {
                return Ok(());
            }
        }
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT d.id FROM databases d JOIN instances i ON i.id = d.instance_id \
             WHERE jsonb_typeof(i.spec -> 'backup') = 'object' AND d.status <> 'deleting' ORDER BY d.id LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(&state.db)
        .await?;
        for id in ids {
            let mut tx = state.db.begin().await?;
            if repo::databases::lock_one(&mut tx, id).await?.is_none() {
                continue;
            }
            let bumped = crate::db::controller::respec(&mut tx, state, id).await?;
            Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
        }
        Ok(())
    }
    .await;
    if let Err(err) = done {
        tracing::warn!(error = ?err, "superseded installation: stopping the databases' archiving failed");
    }
}
