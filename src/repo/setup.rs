use sqlx::PgExecutor;

pub async fn is_done(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM instance_setup)").fetch_one(db).await
}

/// Claims the singleton setup row; `false` if another setup already committed.
pub async fn claim(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    let row: Option<bool> = sqlx::query_scalar(
        "INSERT INTO instance_setup (singleton) VALUES (true) ON CONFLICT DO NOTHING RETURNING singleton",
    )
    .fetch_optional(db)
    .await?;
    Ok(row.is_some())
}
