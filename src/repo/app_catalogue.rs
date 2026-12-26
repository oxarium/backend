//! The catalogue of apps that was downloaded last (migration 0130).

use sqlx::PgExecutor;
use time::OffsetDateTime;

/// When the stored one was made. None: there is none.
pub async fn generated_at(db: impl PgExecutor<'_>) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar("SELECT max(generated_at) FROM app_catalogue").fetch_one(db).await
}

pub async fn file(db: impl PgExecutor<'_>) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let file: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT file FROM app_catalogue").fetch_optional(db).await?;
    Ok(file.flatten())
}

/// Makes the row, once: the first console asks a day after `carried` was made, or now.
pub async fn begin(db: impl PgExecutor<'_>, carried: Option<OffsetDateTime>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO app_catalogue (ask_at) VALUES (greatest(now(), $1::timestamptz + interval '1 day')) \
         ON CONFLICT (singleton) DO NOTHING",
    )
    .bind(carried)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether it is time to ask. Only one of several consoles gets a yes, and an hour later the next one
/// does, unless the first has said [`asked`] by then.
pub async fn take_turn(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE app_catalogue SET ask_at = now() + interval '1 hour' WHERE ask_at <= now()")
        .execute(db)
        .await
        .map(|done| done.rows_affected() > 0)
}

/// An answer came: the next question is in a day, and somewhere in the hour after that.
pub async fn asked(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_catalogue SET ask_at = now() + interval '1 day' + random() * interval '1 hour'")
        .execute(db)
        .await
        .map(|_| ())
}

/// Whether `file` took the place of an older one.
pub async fn store(db: impl PgExecutor<'_>, at: OffsetDateTime, file: &[u8]) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE app_catalogue SET generated_at = $1, file = $2 WHERE generated_at IS NULL OR generated_at < $1")
        .bind(at)
        .bind(file)
        .execute(db)
        .await
        .map(|done| done.rows_affected() > 0)
}
