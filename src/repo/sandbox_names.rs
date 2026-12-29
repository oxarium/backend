//! Names for ports of sandboxes, made before somebody asks for one (migration 0148).

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

/// Takes one that nobody has had. Also how many are left then.
pub async fn take(conn: &mut PgConnection, domain: &str) -> Result<Option<(String, i64)>, sqlx::Error> {
    // Whoever has waited for the row sees what the one before them has left in it.
    let first: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, free[1] FROM sandbox_names \
         WHERE state = 'good' AND domain = $1 AND given_until > now() AND cardinality(free) > 0 \
         ORDER BY given_until LIMIT 1 FOR UPDATE",
    )
    .bind(domain)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, hostname)) = first else { return Ok(None) };
    sqlx::query("UPDATE sandbox_names SET free = free[2:] WHERE id = $1").bind(id).execute(&mut *conn).await?;
    let left: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(cardinality(free)), 0)::bigint FROM sandbox_names \
         WHERE state = 'good' AND domain = $1 AND given_until > now()",
    )
    .bind(domain)
    .fetch_one(conn)
    .await?;
    Ok(Some((hostname, left)))
}

/// Orders a certificate for these, unless one is ordered already or the last seven days have had `a_week`.
pub async fn order(db: impl PgExecutor<'_>, domain: &str, names: &[String], a_week: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sandbox_names (id, domain, names, free) SELECT $1, $2, $3, $3 \
         WHERE (SELECT count(*) FROM sandbox_names WHERE created_at > now() - interval '7 days') < $4 \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(domain)
    .bind(names)
    .bind(a_week)
    .execute(db)
    .await
    .map(|_| ())
}

/// How things stand for whoever needs a name.
#[derive(Debug, FromRow)]
pub struct Standing {
    /// There are some.
    pub there: bool,
    /// Others are on their way.
    pub ordered: bool,
    /// The CA has refused those, with these words, and is not asked again yet.
    pub refused: Option<String>,
    /// So many seconds until it is, or until the week has room for another certificate.
    pub again_s: Option<f64>,
}

pub async fn standing(db: impl PgExecutor<'_>, domain: &str) -> Result<Standing, sqlx::Error> {
    sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM sandbox_names WHERE state = 'good' AND domain = $1 AND given_until > now() \
                          AND cardinality(free) > 0) AS there, \
                o.id IS NOT NULL AS ordered, CASE WHEN o.next_step_at > now() THEN o.refused END AS refused, \
                extract(epoch FROM coalesce(o.next_step_at, w.began + interval '7 days') - now())::float8 AS again_s \
         FROM (SELECT min(created_at) AS began FROM sandbox_names WHERE created_at > now() - interval '7 days') w \
              LEFT JOIN sandbox_names o ON o.state = 'ordered'",
    )
    .bind(domain)
    .fetch_one(db)
    .await
}

/// A certificate that a CA is asked for.
#[derive(Debug, FromRow)]
pub struct Ordered {
    pub id: Uuid,
    pub names: Vec<String>,
}

/// The one that is ordered, when it is time for its next step.
pub async fn due(db: impl PgExecutor<'_>) -> Result<Option<Ordered>, sqlx::Error> {
    sqlx::query_as("SELECT id, names FROM sandbox_names WHERE state = 'ordered' AND next_step_at <= now()")
        .fetch_optional(db)
        .await
}

/// Publishes the challenges of an order for the routers, as long as there is one; whether one of them is new.
pub async fn put_challenges(
    db: impl PgExecutor<'_>,
    order: &Ordered,
    hostnames: &[&str],
    tokens: &[&str],
    key_authorizations: &[&str],
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO acme_challenges (hostname, token, key_authorization) \
         SELECT * FROM unnest($2::text[], $3::text[], $4::text[]) \
         WHERE EXISTS (SELECT 1 FROM sandbox_names WHERE id = $1 AND state = 'ordered') ON CONFLICT (token) DO NOTHING",
    )
    .bind(order.id)
    .bind(hostnames)
    .bind(tokens)
    .bind(key_authorizations)
    .execute(db)
    .await
    .map(|r| r.rows_affected() > 0)
}

async fn clear_challenges(db: impl PgExecutor<'_>, names: &[String]) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM acme_challenges WHERE hostname = ANY($1) AND domain_id IS NULL")
        .bind(names)
        .execute(db)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// The CA has refused them. After the first time it is asked once more in `once_more_s`, if that is given; otherwise
/// when so much time has passed as since they were ordered, within the bounds. Whether the routers have to hear of it.
pub async fn refused(
    conn: &mut PgConnection,
    order: &Ordered,
    words: &str,
    once_more_s: Option<f64>,
    at_least_s: f64,
    at_most_s: f64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE sandbox_names SET refused = $2, next_step_at = now() \
           + coalesce(CASE WHEN refused IS NULL THEN make_interval(secs => $5) END, \
                      least(greatest(now() - created_at, make_interval(secs => $3)), make_interval(secs => $4))) \
         WHERE id = $1",
    )
    .bind(order.id)
    .bind(words)
    .bind(at_least_s)
    .bind(at_most_s)
    .bind(once_more_s)
    .execute(&mut *conn)
    .await?;
    clear_challenges(conn, &order.names).await
}

/// Their certificate is here, and names are given out of it until then.
pub async fn good(
    conn: &mut PgConnection,
    order: &Ordered,
    certificate_id: Uuid,
    chain_pem: &str,
    key: &Sealed,
    not_after: OffsetDateTime,
    given_until: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO certificates (id, origin, names, chain_pem, key_key_id, key_sealed, not_after) \
         VALUES ($1, 'acme', $2, $3, $4, $5, $6)",
    )
    .bind(certificate_id)
    .bind(&order.names)
    .bind(chain_pem)
    .bind(&key.key_id)
    .bind(&key.blob)
    .bind(not_after)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sandbox_names SET state = 'good', certificate_id = $2, given_until = $3, refused = NULL WHERE id = $1",
    )
    .bind(order.id)
    .bind(certificate_id)
    .bind(given_until)
    .execute(&mut *conn)
    .await?;
    clear_challenges(conn, &order.names).await.map(|_| ())
}

/// Lets go of what nobody needs any more: orders for another domain than this one, and certificates whose names are not
/// given out any longer, as soon as the last sandbox that has one is over. Whether the routers have to hear of it.
pub async fn let_go(conn: &mut PgConnection, domain: Option<&str>) -> Result<bool, sqlx::Error> {
    let left: Vec<Vec<String>> = sqlx::query_scalar(
        "DELETE FROM sandbox_names WHERE state = 'ordered' AND domain IS DISTINCT FROM $1 RETURNING names",
    )
    .bind(domain)
    .fetch_all(&mut *conn)
    .await?;
    for names in &left {
        clear_challenges(&mut *conn, names).await?;
        super::acme::delete_order(&mut *conn, names.first().map(String::as_str).unwrap_or_default()).await?;
    }
    // Whoever has just taken the last name of one is seen by the next statement.
    sqlx::query("SELECT id FROM sandbox_names WHERE state = 'good' FOR UPDATE").execute(&mut *conn).await?;
    sqlx::query(
        "UPDATE sandbox_names n SET state = 'over', certificate_id = NULL WHERE state = 'good' \
           AND (domain IS DISTINCT FROM $1 OR given_until <= now() OR cardinality(free) = 0) \
           AND NOT EXISTS (SELECT 1 FROM sandbox_addresses a JOIN sandboxes s ON s.id = a.sandbox_id \
                           WHERE a.hostname = ANY (n.names) AND s.state <> 'ended')",
    )
    .bind(domain)
    .execute(&mut *conn)
    .await?;
    // No other certificate of a CA has several names. (On a copy of the console these are there without their names.)
    let gone = sqlx::query(
        "DELETE FROM certificates c WHERE origin = 'acme' AND cardinality(names) > 1 \
           AND NOT EXISTS (SELECT 1 FROM sandbox_names n WHERE n.certificate_id = c.id)",
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM sandbox_names WHERE state = 'over' AND created_at <= now() - interval '7 days'")
        .execute(conn)
        .await?;
    Ok(gone > 0 || !left.is_empty())
}
