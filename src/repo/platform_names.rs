//! Addresses that people typed and that may lie under the server's own names ([`crate::names`]).

use sqlx::{PgConnection, PgExecutor};

/// Every `https` address in the projects' sign-in settings and of the webhook endpoints, once.
pub async fn typed_urls(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT t.url FROM (\
           SELECT unnest(redirect_uris || post_logout_redirect_uris \
                         || ARRAY[email_link, logo_url, terms_url, privacy_url]) FROM project_auth \
           UNION ALL SELECT url FROM webhook_endpoints) AS t (url) \
         WHERE starts_with(t.url, 'https://')",
    )
    .fetch_all(db)
    .await
}

/// `was[i]` becomes `now[i]` wherever [`typed_urls`] looks.
pub async fn replace_urls(conn: &mut PgConnection, was: &[String], now: &[String]) -> Result<(), sqlx::Error> {
    if was.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "WITH m AS (SELECT * FROM unnest($1::text[], $2::text[]) AS m (was, now)) \
         UPDATE project_auth a SET \
           redirect_uris = ARRAY(SELECT coalesce(m.now, u.url) FROM unnest(a.redirect_uris) \
             WITH ORDINALITY AS u (url, n) LEFT JOIN m ON m.was = u.url ORDER BY u.n), \
           post_logout_redirect_uris = ARRAY(SELECT coalesce(m.now, u.url) FROM unnest(a.post_logout_redirect_uris) \
             WITH ORDINALITY AS u (url, n) LEFT JOIN m ON m.was = u.url ORDER BY u.n), \
           email_link = coalesce((SELECT m.now FROM m WHERE m.was = a.email_link), a.email_link), \
           logo_url = coalesce((SELECT m.now FROM m WHERE m.was = a.logo_url), a.logo_url), \
           terms_url = coalesce((SELECT m.now FROM m WHERE m.was = a.terms_url), a.terms_url), \
           privacy_url = coalesce((SELECT m.now FROM m WHERE m.was = a.privacy_url), a.privacy_url), \
           updated_at = now() \
         WHERE (a.redirect_uris || a.post_logout_redirect_uris \
                || ARRAY[a.email_link, a.logo_url, a.terms_url, a.privacy_url]) && $1",
    )
    .bind(was)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE webhook_endpoints e SET url = m.now, updated_at = now() \
           FROM unnest($1::text[], $2::text[]) AS m (was, now) WHERE e.url = m.was",
    )
    .bind(was)
    .bind(now)
    .execute(conn)
    .await
    .map(|_| ())
}

/// The names that projects' passkeys are bound to.
pub async fn passkey_names(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    let names = "SELECT DISTINCT passkeys_rp_id FROM project_auth WHERE passkeys_rp_id IS NOT NULL";
    sqlx::query_scalar(names).fetch_all(db).await
}

/// `was[i]` becomes `now[i]`. The passkeys themselves stay with the name that they were added under.
pub async fn replace_passkey_names(db: impl PgExecutor<'_>, was: &[String], now: &[String]) -> Result<(), sqlx::Error> {
    if was.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE project_auth a SET passkeys_rp_id = m.now, updated_at = now() \
           FROM unnest($1::text[], $2::text[]) AS m (was, now) WHERE a.passkeys_rp_id = m.was",
    )
    .bind(was)
    .bind(now)
    .execute(db)
    .await
    .map(|_| ())
}

/// The hosts that custom domains redirect to.
pub async fn redirect_targets(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT redirect_to FROM domains WHERE redirect_to IS NOT NULL").fetch_all(db).await
}

pub async fn replace_redirect_targets(
    db: impl PgExecutor<'_>,
    was: &[String],
    now: &[String],
) -> Result<(), sqlx::Error> {
    if was.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE domains d SET redirect_to = m.now FROM unnest($1::text[], $2::text[]) AS m (was, now) \
          WHERE d.redirect_to = m.was",
    )
    .bind(was)
    .bind(now)
    .execute(db)
    .await
    .map(|_| ())
}
