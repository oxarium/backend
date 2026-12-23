//! Subscriptions (BL-08) and entitlements (BL-09) in the Workspace DB.
//! Payments write them (see [`crate::billing::payments`]); here are the
//! reads, what admins do by hand, and the timer's work.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::model::{Interval, SubscriptionStatus};
use crate::enduser::users::IN_VIEW;
use crate::params;
use crate::wsdb::{Conn, DbError, rows, statement};

/// A subscription as stored, with the user's address now.
#[derive(Clone, Debug, Deserialize)]
pub struct SubscriptionRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub user_id: Uuid,
    pub product_id: Uuid,
    pub status: SubscriptionStatus,
    pub interval: Interval,
    pub grace_days: i32,
    pub entitlement: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub current_period_end: OffsetDateTime,
    #[serde(default)]
    pub reminders: i32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub reminder_sent_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub canceled_at: Option<OffsetDateTime>,
    pub renewals: i32,
    #[serde(default)]
    pub email: Option<String>,
}

/// `Subscription` of the contract; the product's name and current price
/// come from the control plane.
#[derive(Clone, Debug, Serialize)]
pub struct Subscription {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub status: SubscriptionStatus,
    pub user_id: Uuid,
    pub customer_email: String,
    pub product_id: Uuid,
    pub product_name: String,
    pub amount: i64,
    pub currency: String,
    pub interval: Interval,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub current_period_end: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub reminder_sent_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub canceled_at: Option<OffsetDateTime>,
    pub renewals: i32,
}

impl Subscription {
    pub fn from_row(row: SubscriptionRow, product_name: &str, amount: i64, currency: &str) -> Self {
        Self {
            id: row.id,
            project_id: row.project_id,
            environment_id: row.environment_id,
            status: row.status,
            user_id: row.user_id,
            customer_email: row.email.unwrap_or_default(),
            product_id: row.product_id,
            product_name: product_name.to_owned(),
            amount,
            currency: currency.to_owned(),
            interval: row.interval,
            started_at: row.started_at,
            current_period_end: row.current_period_end,
            reminder_sent_at: row.reminder_sent_at,
            canceled_at: row.canceled_at,
            renewals: row.renewals,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionFilter {
    pub project_id: Uuid,
    pub environment_id: Option<Uuid>,
    pub status: Option<SubscriptionStatus>,
    pub user_id: Option<Uuid>,
    pub before: Option<Uuid>,
    pub limit: i64,
    /// The server API: `user_id` and the rows name the project's accounts
    /// (their ids and addresses), and only subscriptions of its accounts
    /// are listed. Otherwise persons (the console).
    pub named: bool,
}

macro_rules! subscription_json {
    () => {
        "to_jsonb(s) || jsonb_build_object('email', (SELECT u.email FROM auth.users u WHERE u.id = s.user_id))"
    };
}

/// Subscriptions of a project, newest first.
pub async fn subscriptions(conn: &mut Conn, f: &SubscriptionFilter) -> Result<Vec<SubscriptionRow>, DbError> {
    let params = params![f.project_id, f.environment_id, f.status, f.user_id, f.before, f.limit];
    if !f.named {
        return conn
            .query(
                concat!(
                    "SELECT ",
                    subscription_json!(),
                    " FROM billing.subscriptions s \
                      WHERE s.project_id = $1::uuid \
                        AND ($2::uuid IS NULL OR s.environment_id = $2::uuid) \
                        AND ($3::text IS NULL OR s.status = $3) \
                        AND ($4::uuid IS NULL OR s.user_id = $4::uuid) \
                        AND ($5::uuid IS NULL OR s.id < $5::uuid) \
                      ORDER BY s.id DESC LIMIT $6::bigint"
                ),
                params,
            )
            .await;
    }
    // An ended account's subscription is under the ending's key: its
    // account's id from `ended_accounts`, no address.
    conn.query(&subscriptions_named_sql(), params).await
}

/// The statement of a project's own listing of [`subscriptions`] (public
/// for its plan check). $1 project, $2 environment, $3 status, $4 account
/// id, $5 before, $6 limit.
#[doc(hidden)]
pub fn subscriptions_named_sql() -> String {
    format!(
        "SELECT to_jsonb(s) || jsonb_build_object('user_id', {account}, \
                                                  'email', CASE WHEN {consented} THEN coalesce(c.email, u.email) END) \
           FROM billing.subscriptions s \
           LEFT JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = s.project_id \
           LEFT JOIN auth.users u ON u.id = c.user_id \
           LEFT JOIN auth_private.ended_accounts ea ON ea.key = s.user_id AND ea.project_id = s.project_id \
          WHERE s.project_id = $1::uuid AND (c.user_id IS NOT NULL OR ea.key IS NOT NULL) \
            AND ($2::uuid IS NULL OR s.environment_id = $2::uuid) \
            AND ($3::text IS NULL OR s.status = $3) \
            AND ($4::uuid IS NULL OR s.user_id IN ({person}, {ended})) AND {IN_VIEW} \
            AND ($5::uuid IS NULL OR s.id < $5::uuid) \
          ORDER BY s.id DESC LIMIT $6::bigint",
        consented = crate::enduser::users::consented("c"),
        account = "coalesce(c.subject, c.user_id, ea.account_id)",
        // One account's subscriptions by its ids first, onto `subscriptions_user_idx`.
        person = crate::enduser::users::person_named("$1::uuid", "$4::uuid"),
        ended = crate::billing::ledger::ended_key("$1::uuid", "$4::uuid"),
    )
}

/// One subscription.
pub async fn subscription(conn: &mut Conn, id: Uuid) -> Result<Option<SubscriptionRow>, DbError> {
    let rows: Vec<SubscriptionRow> = conn
        .query(
            concat!("SELECT ", subscription_json!(), " FROM billing.subscriptions s WHERE s.id = $1::uuid"),
            params![id],
        )
        .await?;
    Ok(rows.into_iter().next())
}

/// Cancels: access stays until the period end, then nothing renews. With
/// `user_id`, only that user's own subscription. `None`: not cancelable.
pub async fn cancel(
    conn: &mut Conn,
    project_id: Uuid,
    id: Uuid,
    user_id: Option<Uuid>,
) -> Result<Option<SubscriptionRow>, DbError> {
    let results = conn
        .run(&[statement(
            concat!(
                "WITH s AS ( \
                     UPDATE billing.subscriptions SET status = 'canceled', canceled_at = now(), updated_at = now() \
                      WHERE id = $1::uuid AND project_id = $2::uuid AND status IN ('active', 'ending') \
                        AND ($3::uuid IS NULL OR user_id = $3::uuid) \
                     RETURNING * \
                 ), e AS ( \
                     UPDATE billing.entitlements e SET expires_at = s.current_period_end, updated_at = now() \
                       FROM s WHERE e.source = 'subscription' AND e.source_id = s.id \
                 ), o AS ( \
                     INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
                     SELECT $4::uuid, 'subscription.canceled', s.project_id, s.environment_id, s.user_id, \
                            jsonb_build_object('subscription', to_jsonb(s) - 'reminders') \
                       FROM s \
                 ) SELECT ",
                subscription_json!(),
                " FROM s"
            ),
            params![id, project_id, user_id, Uuid::now_v7()],
        )])
        .await?;
    Ok(results.first().map(rows::<SubscriptionRow>).transpose()?.and_then(|mut r| r.pop()))
}

/// Whether the project has this subscription (in any status).
pub async fn subscription_exists(conn: &mut Conn, project_id: Uuid, id: Uuid) -> Result<bool, DbError> {
    Ok(conn
        .query_opt::<serde_json::Value>(
            "SELECT jsonb_build_object('id', s.id) FROM billing.subscriptions s \
              WHERE s.id = $1::uuid AND s.project_id = $2::uuid",
            params![id, project_id],
        )
        .await?
        .is_some())
}

/// Subscriptions whose next reminder is due: seven days before the end
/// (the first), one day before (the second). At most `limit`.
pub async fn due_reminders(conn: &mut Conn, limit: i64) -> Result<Vec<SubscriptionRow>, DbError> {
    conn.query(
        concat!(
            "SELECT ",
            subscription_json!(),
            " FROM billing.subscriptions s \
              WHERE s.status IN ('active', 'ending') AND s.current_period_end > now() \
                AND ((s.reminders = 0 AND s.current_period_end <= now() + interval '7 days') \
                  OR (s.reminders = 1 AND s.current_period_end <= now() + interval '1 day')) \
              ORDER BY s.current_period_end LIMIT $1::bigint"
        ),
        params![limit],
    )
    .await
}

/// Records one reminder (if no other replica did): the count, `ending`
/// with its event on the first, and the email. `false`: already done.
pub async fn remind(conn: &mut Conn, row: &SubscriptionRow, subject: &str, body: &str) -> Result<bool, DbError> {
    let results = conn
        .run(&[statement(
            "WITH s AS ( \
                 UPDATE billing.subscriptions SET reminders = reminders + 1, status = 'ending', \
                        reminder_sent_at = now(), updated_at = now() \
                  WHERE id = $1::uuid AND reminders = $2::integer AND status IN ('active', 'ending') \
                 RETURNING * \
             ), o AS ( \
                 INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
                 SELECT $3::uuid, 'subscription.ending', s.project_id, s.environment_id, s.user_id, \
                        jsonb_build_object('subscription', to_jsonb(s) - 'reminders') \
                   FROM s WHERE s.reminders = 1 \
             ), m AS ( \
                 INSERT INTO billing.mail_queue (id, project_id, kind, recipient, subject, body_text) \
                 SELECT $4::uuid, s.project_id, 'renewal_reminder', u.email, $5, $6 \
                   FROM s JOIN auth.users u ON u.id = s.user_id \
             ) SELECT jsonb_build_object('id', s.id) FROM s",
            params![row.id, row.reminders, Uuid::now_v7(), Uuid::now_v7(), subject, body],
        )])
        .await?;
    Ok(results.first().is_some_and(|r| !r.rows.is_empty()))
}

/// Ends the subscriptions past their period and grace, with the event.
/// Returns how many.
pub async fn expire_due(conn: &mut Conn) -> Result<u64, DbError> {
    conn.execute(
        "WITH s AS ( \
             UPDATE billing.subscriptions SET status = 'expired', updated_at = now() \
              WHERE status IN ('active', 'ending') \
                AND current_period_end + make_interval(days => grace_days) < now() \
             RETURNING * \
         ) INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
           SELECT uuidv7(), 'subscription.expired', s.project_id, s.environment_id, s.user_id, \
                  jsonb_build_object('subscription', to_jsonb(s) - 'reminders') \
             FROM s",
        Vec::new(),
    )
    .await
}

/// `Entitlement` of the contract.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entitlement {
    pub entitlement: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    pub source: String,
    pub source_id: Option<Uuid>,
}

/// What the user has access to now: per name, the grant that lasts longest.
/// `named_in`: the project whose account `user_id` is (the server API);
/// `None`: the person's id (the console).
pub async fn entitlements(
    conn: &mut Conn,
    environment_id: Uuid,
    user_id: Uuid,
    named_in: Option<Uuid>,
) -> Result<Vec<Entitlement>, DbError> {
    let sql = format!(
        "SELECT jsonb_build_object('entitlement', t.entitlement, 'expires_at', t.expires_at, 'source', t.source, \
                                   'source_id', t.source_id) \
           FROM (SELECT DISTINCT ON (e.entitlement) e.entitlement, e.expires_at, e.source, e.source_id \
                   FROM billing.entitlements e \
                  WHERE e.environment_id = $1::uuid AND e.user_id = {} AND e.revoked_at IS NULL \
                    AND (e.expires_at IS NULL OR e.expires_at > now()) \
                  ORDER BY e.entitlement, e.expires_at DESC NULLS FIRST) t",
        crate::enduser::users::person_named("$3::uuid", "$2::uuid")
    );
    conn.query(&sql, params![environment_id, user_id, named_in]).await
}

/// A grant by hand. `false`: no such user in the workspace.
pub async fn grant(
    conn: &mut Conn,
    project_id: Uuid,
    environment_id: Uuid,
    user_id: Uuid,
    entitlement: &str,
    expires_at: Option<OffsetDateTime>,
    reason: &str,
) -> Result<bool, DbError> {
    Ok(conn
        .execute(
            "INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source, \
                                               expires_at, reason) \
             SELECT $1::uuid, $2::uuid, $3::uuid, u.id, $5, 'manual', $6::timestamptz, $7 \
               FROM auth.users u WHERE u.id = $4::uuid",
            params![Uuid::now_v7(), project_id, environment_id, user_id, entitlement, expires_at, reason],
        )
        .await?
        > 0)
}

/// Ends every grant of the name that still counts. Returns how many.
pub async fn revoke(
    conn: &mut Conn,
    environment_id: Uuid,
    user_id: Uuid,
    entitlement: &str,
    reason: &str,
) -> Result<u64, DbError> {
    conn.execute(
        "UPDATE billing.entitlements SET revoked_at = now(), reason = $4, updated_at = now() \
          WHERE environment_id = $1::uuid AND user_id = $2::uuid AND entitlement = $3 AND revoked_at IS NULL \
            AND (expires_at IS NULL OR expires_at > now())",
        params![environment_id, user_id, entitlement, reason],
    )
    .await
}

/// Whether the workspace has a user with this id.
pub async fn user_exists(conn: &mut Conn, user_id: Uuid) -> Result<bool, DbError> {
    Ok(conn
        .query_opt::<serde_json::Value>(
            "SELECT jsonb_build_object('id', u.id) FROM auth.users u WHERE u.id = $1::uuid",
            params![user_id],
        )
        .await?
        .is_some())
}
