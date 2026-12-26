//! Payments in the Workspace DB (billing.md "Checkout"): creation with a
//! reference and an idempotency key, the payer's choice of method, and the
//! moves between statuses. Each move is one transaction that also writes
//! what follows from it: grants, receipt, revenue, timeline, outbox event.
//!
//! A status only moves along `pending` → `paid` | `failed` | `expired`,
//! `awaiting_review` → `paid` | `failed` | `expired`, `paid` →
//! `partially_refunded` → `refunded`. Every move is a guarded `UPDATE`
//! (`WHERE status IN …`), so a notification, the reconciliation and an
//! admin deciding at the same moment produce one result and one set of
//! side effects. A provider that says "paid" about an expired or failed
//! payment is believed (the money moved): those two may still become paid.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::ledger::{self, Origin, Post};
use crate::billing::model::{Direction, Interval, Method, Mode, PaymentStatus, ProductKind, ProviderKind};
use crate::billing::provider::Instructions;
use crate::enduser::users;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::params;
use crate::wsdb::{Conn, DbError, rows, statement};

/// What paying grants, frozen when the payment is created.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grants {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_days: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<Interval>,
    #[serde(default)]
    pub grace_days: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proof {
    pub key: String,
    pub content_type: String,
    pub size: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Review {
    pub decision: String,
    pub note: Option<String>,
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// A payment as the Workspace DB stores it (`to_jsonb` of the row).
#[derive(Clone, Debug, Deserialize)]
pub struct PaymentRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub reference: String,
    pub status: PaymentStatus,
    pub mode: Mode,
    pub amount: i64,
    pub unique_code: Option<i32>,
    pub refunded_amount: i64,
    pub currency: String,
    pub method: Option<Method>,
    pub provider: Option<ProviderKind>,
    pub connection_id: Option<Uuid>,
    pub provider_ref: Option<String>,
    pub provider_payment_ref: Option<String>,
    pub instructions: Option<Instructions>,
    pub product_id: Uuid,
    pub product_key: String,
    pub product_name: String,
    pub kind: ProductKind,
    pub price_version: i32,
    #[serde(default)]
    pub grants: Grants,
    pub user_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub customer_name: Option<String>,
    /// The app's own, as text: hundreds of payments are read at once, and
    /// any JSON takes many times its text as values.
    #[serde(default)]
    pub metadata: Box<RawValue>,
    pub success_url: Option<String>,
    pub cancel_url: Option<String>,
    #[serde(default)]
    pub proofs: Vec<Proof>,
    pub receipt_number: Option<String>,
    pub review: Option<Review>,
    /// `\x<hex>` as `to_jsonb` writes a `bytea`.
    pub request_hash: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub paid_at: Option<OffsetDateTime>,
}

impl PaymentRow {
    /// What the payer sends: the amount, plus the unique code of a manual
    /// transfer.
    pub fn payable(&self) -> i64 {
        self.amount + i64::from(self.unique_code.unwrap_or(0))
    }

    /// Whether it renews a subscription (`renewal_of` in its metadata).
    pub fn renews(&self) -> bool {
        serde_json::from_str::<BTreeMap<String, IgnoredAny>>(self.metadata.get())
            .is_ok_and(|fields| fields.contains_key("renewal_of"))
    }
}

/// `Payment` of the contract.
#[derive(Clone, Debug, Serialize)]
pub struct Payment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub reference: String,
    pub status: PaymentStatus,
    pub mode: Mode,
    pub amount: i64,
    pub unique_code: Option<i32>,
    pub refunded_amount: i64,
    pub currency: String,
    pub method: Option<Method>,
    pub provider: Option<ProviderKind>,
    pub provider_ref: Option<String>,
    pub product_id: Uuid,
    pub product_name: String,
    pub kind: ProductKind,
    pub user_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub has_proof: bool,
    pub receipt_number: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub paid_at: Option<OffsetDateTime>,
}

impl From<&PaymentRow> for Payment {
    fn from(row: &PaymentRow) -> Self {
        Self {
            id: row.id,
            project_id: row.project_id,
            environment_id: row.environment_id,
            reference: row.reference.clone(),
            status: row.status,
            mode: row.mode,
            amount: row.amount,
            unique_code: row.unique_code,
            refunded_amount: row.refunded_amount,
            currency: row.currency.clone(),
            method: row.method,
            provider: row.provider,
            provider_ref: row.provider_ref.clone(),
            product_id: row.product_id,
            product_name: row.product_name.clone(),
            kind: row.kind,
            user_id: row.user_id,
            customer_email: row.customer_email.clone(),
            has_proof: !row.proofs.is_empty(),
            receipt_number: row.receipt_number.clone(),
            created_at: row.created_at,
            expires_at: row.expires_at,
            paid_at: row.paid_at,
        }
    }
}

/// The `payment` object of an outbox event, built from the row `p` in SQL
/// (the PRD's fields first, then the rest of `Payment`).
macro_rules! payment_json {
    () => {
        "jsonb_build_object('payment_id', p.id, 'reference', p.reference, 'user_id', p.user_id, \
            'product_id', p.product_id, 'kind', p.kind, 'amount', p.amount, 'currency', p.currency, \
            'method', p.method, 'provider', p.provider, 'provider_ref', p.provider_ref, 'paid_at', p.paid_at, \
            'metadata', p.metadata) \
         || jsonb_build_object('id', p.id, 'project_id', p.project_id, 'environment_id', p.environment_id, \
            'status', p.status, 'mode', p.mode, 'unique_code', p.unique_code, \
            'refunded_amount', p.refunded_amount, 'product_name', p.product_name, \
            'customer_email', p.customer_email, 'has_proof', jsonb_array_length(p.proofs) > 0, \
            'receipt_number', p.receipt_number, 'created_at', p.created_at, 'expires_at', p.expires_at)"
    };
}

// ----------------------------------------------------------------- create

pub struct NewPayment<'a> {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub reference_prefix: &'a str,
    pub mode: Mode,
    pub amount: i64,
    pub currency: &'a str,
    pub product_id: Uuid,
    pub product_key: &'a str,
    pub product_name: &'a str,
    pub kind: ProductKind,
    pub price_version: i32,
    pub grants: &'a Grants,
    pub user_id: Option<Uuid>,
    pub customer_email: Option<&'a str>,
    pub customer_name: Option<&'a str>,
    pub metadata: &'a Value,
    pub success_url: Option<&'a str>,
    pub cancel_url: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    /// Hex of what makes two requests the same under one key.
    pub request_hash: &'a str,
    /// Open payments the user may have in the project.
    pub max_open: i64,
    /// The project whose account `user_id` is (the server API), which the
    /// payment answered names too; `None`: the person's id.
    pub named_in: Option<Uuid>,
}

/// $1 id, $2 project, $3 environment, $4 prefix, $5 mode, $6 amount,
/// $7 currency, $8 product, $9 key, $10 name, $11 kind, $12 version,
/// $13 grants, $14 user, $15 email, $16 name, $17 metadata, $18 success,
/// $19 cancel, $20 idempotency key, $21 hash, $22 event id, $23 most open
/// payments of the user, $24 outbox id, $25 the project that names `$14`
/// (null: a person).
static CREATE_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH who AS (SELECT {who} AS id), existing AS ( \
    SELECT to_jsonb(e) AS j FROM billing.payments e \
     WHERE e.project_id = $2::uuid AND e.idempotency_key = $20 \
), known AS ( \
    SELECT $14::uuid IS NULL OR EXISTS (SELECT 1 FROM auth.users u WHERE u.id = (SELECT id FROM who)) AS ok \
), room AS ( \
    SELECT (SELECT id FROM who) IS NULL OR (SELECT count(*) FROM billing.payments o \
                                  WHERE o.project_id = $2::uuid AND o.user_id = (SELECT id FROM who) \
                                    AND o.status IN ('pending', 'awaiting_review') AND o.expires_at > now()) \
                                < $23::bigint AS ok \
), n AS ( \
    INSERT INTO billing.counters (project_id, name, value) \
    SELECT $2::uuid, 'reference', 1 FROM known, room \
     WHERE known.ok AND room.ok AND NOT EXISTS (SELECT 1 FROM existing) \
    ON CONFLICT (project_id, name) DO UPDATE SET value = billing.counters.value + 1 \
    RETURNING value \
), p AS ( \
    INSERT INTO billing.payments (id, project_id, environment_id, reference, mode, amount, currency, product_id, \
                                  product_key, product_name, kind, price_version, grants, user_id, \
                                  customer_email, customer_name, metadata, success_url, cancel_url, \
                                  idempotency_key, request_hash, expires_at) \
    SELECT $1::uuid, $2::uuid, $3::uuid, $4 || '-' || lpad(n.value::text, 6, '0'), $5, $6::bigint, $7, \
           $8::uuid, $9, $10, $11, $12::integer, $13::jsonb, (SELECT id FROM who), $15, $16, $17::jsonb, $18, $19, $20, \
           decode($21, 'hex'), now() + interval '24 hours' \
      FROM n \
    RETURNING * \
), ev AS ( \
    INSERT INTO billing.payment_events (id, payment_id, source, status) \
    SELECT $22::uuid, p.id, 'checkout', 'pending' FROM p \
), ob AS ( \
    INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
    SELECT $24::uuid, 'payment.pending', p.project_id, p.environment_id, p.user_id, \
           jsonb_build_object('payment', {payment}) FROM p \
) \
SELECT jsonb_build_object('created', (SELECT to_jsonb(p) || {named} FROM p), \
                          'existing', (SELECT j || {named} FROM existing), \
                          'user', (SELECT ok FROM known), 'room', (SELECT ok FROM room))",
        who = users::person_named("$25::uuid", "$14::uuid"),
        payment = payment_json!(),
        named = "CASE WHEN $25::uuid IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('user_id', $14::uuid) END",
    )
});

#[derive(Deserialize)]
struct Created {
    created: Option<PaymentRow>,
    existing: Option<PaymentRow>,
    user: bool,
    room: bool,
}

/// Creates a `pending` payment, valid for 24 h. With an idempotency key,
/// the same request again answers the first payment (`true`); the key with
/// another request is `409 idempotency_key_reused`.
pub async fn create(conn: &mut Conn, new: &NewPayment<'_>) -> AppResult<(PaymentRow, bool)> {
    let grants = serde_json::to_string(new.grants).map_err(AppError::internal)?;
    let metadata = new.metadata.to_string();
    for attempt in 0..2 {
        let result = conn
            .query_one::<Created>(
                &CREATE_SQL,
                params![
                    Uuid::now_v7(),
                    new.project_id,
                    new.environment_id,
                    new.reference_prefix,
                    new.mode,
                    new.amount,
                    new.currency,
                    new.product_id,
                    new.product_key,
                    new.product_name,
                    new.kind,
                    new.price_version,
                    grants,
                    new.user_id,
                    new.customer_email,
                    new.customer_name,
                    metadata,
                    new.success_url,
                    new.cancel_url,
                    new.idempotency_key,
                    new.request_hash,
                    Uuid::now_v7(),
                    new.max_open,
                    Uuid::now_v7(),
                    new.named_in
                ],
            )
            .await;
        let created = match result {
            Ok(created) => created,
            // The same key at the same moment: the other request won.
            Err(err) if attempt == 0 && err.unique_violation() == Some("payments_idempotency_key") => continue,
            Err(err) => return Err(err.into()),
        };
        return match created {
            Created { created: Some(row), .. } => Ok((row, false)),
            Created { existing: Some(row), .. } => {
                if row.request_hash.as_deref().and_then(|h| h.strip_prefix("\\x")) == Some(new.request_hash) {
                    Ok((row, true))
                } else {
                    Err(AppError::idempotency_key_reused())
                }
            }
            Created { user: false, .. } => Err(AppError::field("user_id", "not_found")),
            Created { room: false, .. } => Err(AppError::conflict(
                ErrorCode::Conflict,
                "This user has too many open payments; they expire by themselves or can be paid.",
            )),
            Created { .. } => Err(AppError::internal("payment was not created")),
        };
    }
    Err(AppError::internal("payment creation: idempotency race did not settle"))
}

// ------------------------------------------------------------------ reads

pub async fn get(conn: &mut Conn, id: Uuid) -> Result<Option<PaymentRow>, DbError> {
    conn.query_opt("SELECT to_jsonb(p) FROM billing.payments p WHERE p.id = $1::uuid", params![id]).await
}

pub async fn by_reference(conn: &mut Conn, reference: &str) -> Result<Option<PaymentRow>, DbError> {
    conn.query_opt("SELECT to_jsonb(p) FROM billing.payments p WHERE p.reference = $1", params![reference]).await
}

/// The payment a connection's provider calls `provider_ref`.
pub async fn by_provider_ref(
    conn: &mut Conn,
    connection_id: Uuid,
    provider_ref: &str,
) -> Result<Option<PaymentRow>, DbError> {
    conn.query_opt(
        "SELECT to_jsonb(p) FROM billing.payments p WHERE p.connection_id = $1::uuid AND p.provider_ref = $2",
        params![connection_id, provider_ref],
    )
    .await
}

/// The same by the provider's second id (refund notifications).
pub async fn by_payment_ref(
    conn: &mut Conn,
    connection_id: Uuid,
    payment_ref: &str,
) -> Result<Option<PaymentRow>, DbError> {
    conn.query_opt(
        "SELECT to_jsonb(p) FROM billing.payments p \
          WHERE p.connection_id = $1::uuid AND p.provider_payment_ref = $2",
        params![connection_id, payment_ref],
    )
    .await
}

#[derive(Clone, Debug, Default)]
pub struct Filter<'a> {
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub status: Option<PaymentStatus>,
    pub user_id: Option<Uuid>,
    /// Prefix of the reference or of the customer's email.
    pub search: Option<&'a str>,
    /// Only payments older than this one.
    pub before: Option<Uuid>,
    pub limit: i64,
    /// The server API of this project: `user_id` is its account's id, and
    /// so is each row's (null for a payer without an account there).
    /// `None`: persons (the console).
    pub named_in: Option<Uuid>,
}

/// `%`, `_` and `\` of a `LIKE` pattern, escaped.
fn like_prefix(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// Payments, newest first.
pub async fn list(conn: &mut Conn, filter: &Filter<'_>) -> Result<Vec<PaymentRow>, DbError> {
    let search = filter.search.map(like_prefix);
    let sql = format!(
        "SELECT to_jsonb(p) || {named} FROM billing.payments p \
          WHERE ($1::uuid IS NULL OR p.project_id = $1::uuid) \
            AND ($2::uuid IS NULL OR p.environment_id = $2::uuid) \
            AND ($3::text IS NULL OR p.status = $3) \
            AND ($4::uuid IS NULL OR p.user_id = {person} \
                 OR p.user_id = (SELECT ea.key FROM auth_private.ended_accounts ea \
                                  WHERE ea.project_id = $8::uuid AND ea.account_id = $4::uuid)) \
            AND ($5::text IS NULL OR p.reference LIKE upper($5) OR p.customer_email LIKE lower($5)) \
            AND ($6::uuid IS NULL OR p.id < $6::uuid) \
          ORDER BY p.id DESC LIMIT $7::bigint",
        named = named_user("$8::uuid"),
        person = users::person_named("$8::uuid", "$4::uuid"),
    );
    let params = params![
        filter.project_id,
        filter.environment_id,
        filter.status,
        filter.user_id,
        search,
        filter.before,
        filter.limit,
        filter.named_in
    ];
    conn.query(&sql, params).await
}

/// What replaces a payment `p`'s `user_id` for the project `project` (an
/// SQL parameter) names: its account's id, also of an account that ended
/// (the payment is then under the ending's key); nothing when it is null.
fn named_user(project: &str) -> String {
    format!(
        "CASE WHEN {project} IS NULL THEN '{{}}'::jsonb \
              ELSE jsonb_build_object('user_id', coalesce({}, \
                  (SELECT ea.account_id FROM auth_private.ended_accounts ea \
                    WHERE ea.key = p.user_id AND ea.project_id = p.project_id))) END",
        users::account_id_of("p.project_id", "p.user_id")
    )
}

/// A payment of the project `project_id` as its server API names it (the
/// payer's account id there).
pub async fn get_of_project(conn: &mut Conn, id: Uuid, project_id: Uuid) -> Result<Option<PaymentRow>, DbError> {
    let sql = format!(
        "SELECT to_jsonb(p) || {} FROM billing.payments p WHERE p.id = $1::uuid AND p.project_id = $2::uuid",
        named_user("$2::uuid")
    );
    conn.query_opt(&sql, params![id, project_id]).await
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub source: String,
    pub status: String,
    pub detail: Option<String>,
}

/// The payment's timeline, oldest first.
pub async fn events(conn: &mut Conn, payment_id: Uuid) -> Result<Vec<Event>, DbError> {
    conn.query(
        "SELECT jsonb_build_object('at', e.at, 'source', e.source, 'status', e.status, 'detail', e.detail) \
           FROM billing.payment_events e WHERE e.payment_id = $1::uuid ORDER BY e.id LIMIT 200",
        params![payment_id],
    )
    .await
}

/// Notes on the timeline what a provider said or a lookup answered without
/// a change of status (at most 200 rows are ever shown).
pub async fn note(conn: &mut Conn, payment_id: Uuid, source: &str, status: &str, detail: &str) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO billing.payment_events (id, payment_id, source, status, detail) \
         SELECT $1::uuid, $2::uuid, $3, $4, left($5, 300) \
          WHERE (SELECT count(*) FROM billing.payment_events e WHERE e.payment_id = $2::uuid) < 200",
        params![Uuid::now_v7(), payment_id, source, status, detail],
    )
    .await
    .map(|_| ())
}

// ----------------------------------------------------------------- method

/// Reserves the payment for one method and connection: the first choice
/// wins, a second request sees `None` (and reads what was chosen).
pub async fn claim_method(
    conn: &mut Conn,
    id: Uuid,
    method: Method,
    provider: ProviderKind,
    connection_id: Uuid,
) -> Result<Option<PaymentRow>, DbError> {
    conn.query_opt(
        "UPDATE billing.payments p SET method = $2, provider = $3, connection_id = $4::uuid, updated_at = now() \
          WHERE p.id = $1::uuid AND p.status = 'pending' AND p.method IS NULL AND p.expires_at > now() \
         RETURNING to_jsonb(p)",
        params![id, method, provider, connection_id],
    )
    .await
}

/// Gives the choice back when the provider did not open a transaction.
pub async fn release_method(conn: &mut Conn, id: Uuid) -> Result<(), DbError> {
    conn.execute(
        "UPDATE billing.payments SET method = NULL, provider = NULL, connection_id = NULL, updated_at = now() \
          WHERE id = $1::uuid AND status = 'pending' AND provider_ref IS NULL AND unique_code IS NULL",
        params![id],
    )
    .await
    .map(|_| ())
}

/// Stores what the provider answered for a claimed payment.
pub async fn set_transaction(
    conn: &mut Conn,
    id: Uuid,
    provider_ref: &str,
    instructions: &Instructions,
) -> AppResult<Option<PaymentRow>> {
    let instructions = serde_json::to_string(instructions).map_err(AppError::internal)?;
    Ok(conn
        .query_opt(
            "UPDATE billing.payments p SET provider_ref = $2, instructions = $3::jsonb, updated_at = now() \
              WHERE p.id = $1::uuid AND p.status = 'pending' AND p.provider_ref IS NULL \
             RETURNING to_jsonb(p)",
            params![id, provider_ref, instructions],
        )
        .await?)
}

/// Gives a claimed manual transfer its unique code (1–999): amount plus
/// code names one open payment of the connection. `None` when every code
/// tried is taken (the caller releases the method).
pub async fn set_unique_code(
    conn: &mut Conn,
    id: Uuid,
    instructions: &Instructions,
    codes: &[i32],
) -> AppResult<Option<PaymentRow>> {
    let instructions = serde_json::to_string(instructions).map_err(AppError::internal)?;
    for code in codes {
        let result = conn
            .query_opt::<PaymentRow>(
                "UPDATE billing.payments p SET unique_code = $2::integer, instructions = $3::jsonb, updated_at = now() \
                  WHERE p.id = $1::uuid AND p.status = 'pending' AND p.method = 'manual_transfer' \
                    AND p.unique_code IS NULL \
                 RETURNING to_jsonb(p)",
                params![id, *code, instructions],
            )
            .await;
        match result {
            Ok(row) => return Ok(row),
            Err(err) if err.unique_violation() == Some("payments_unique_code_key") => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(None)
}

/// Adds an uploaded proof (at most three) and asks for review; the payment
/// then waits 72 h for an admin.
pub async fn add_proof(conn: &mut Conn, id: Uuid, proof: &Proof) -> AppResult<Option<PaymentRow>> {
    let proof = serde_json::to_string(proof).map_err(AppError::internal)?;
    Ok(conn
        .query_opt(
            concat!(
                "WITH p AS ( \
                 UPDATE billing.payments SET proofs = proofs || $2::jsonb, status = 'awaiting_review', \
                        expires_at = now() + interval '72 hours', updated_at = now() \
                  WHERE id = $1::uuid AND method = 'manual_transfer' AND status IN ('pending', 'awaiting_review') \
                    AND jsonb_array_length(proofs) < 3 \
                 RETURNING * \
             ), ev AS ( \
                 INSERT INTO billing.payment_events (id, payment_id, source, status, detail) \
                 SELECT $3::uuid, p.id, 'checkout', 'awaiting_review', 'proof of transfer uploaded' FROM p \
             ), ob AS ( \
                 INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
                 SELECT $4::uuid, 'payment.awaiting_review', p.project_id, p.environment_id, p.user_id, \
                        jsonb_build_object('payment', ",
                payment_json!(),
                ") FROM p WHERE jsonb_array_length(p.proofs) = 1 \
             ) SELECT to_jsonb(p) FROM p"
            ),
            params![id, proof, Uuid::now_v7(), Uuid::now_v7()],
        )
        .await?)
}

/// Remembers when reconciliation last asked the provider, and the
/// provider's second id once known.
pub async fn checked(conn: &mut Conn, id: Uuid, payment_ref: Option<&str>) -> Result<(), DbError> {
    conn.execute(
        "UPDATE billing.payments SET checked_at = now(), \
                provider_payment_ref = COALESCE(provider_payment_ref, $2) WHERE id = $1::uuid",
        params![id, payment_ref],
    )
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ moves

/// Why a status moves: who says so and what the timeline shows.
#[derive(Clone, Debug)]
pub struct Cause<'a> {
    /// `notification`, `reconciliation`, `review`, `admin`, `checkout`.
    pub source: &'a str,
    pub detail: Option<&'a str>,
    /// `{ decision, note, by, at }` of a manual review.
    pub review: Option<&'a Review>,
    /// The provider's second id (refund notifications name it).
    pub payment_ref: Option<&'a str>,
}

impl<'a> Cause<'a> {
    pub fn new(source: &'a str) -> Self {
        Self { source, detail: None, review: None, payment_ref: None }
    }
}

/// The receipt email, rendered before the transaction (the receipt page
/// shows the number; the email links to it).
#[derive(Clone, Debug)]
pub struct Mail<'a> {
    pub subject: &'a str,
    pub body: &'a str,
}

const BEGIN: &str = "BEGIN";
const COMMIT: &str = "COMMIT";

async fn abort(conn: &mut Conn) {
    // A connection that cannot roll back is dropped by its owner's Drop.
    let _ = conn.rollback().await;
}

const MARK_PAID_SQL: &str = "\
UPDATE billing.payments p SET status = 'paid', paid_at = now(), updated_at = now(), \
       provider_payment_ref = COALESCE($2, p.provider_payment_ref), \
       review = COALESCE($3::jsonb, p.review) \
 WHERE p.id = $1::uuid AND p.status IN ('pending', 'awaiting_review', 'expired', 'failed') \
   AND ($3::jsonb IS NULL OR p.status = 'awaiting_review') \
RETURNING to_jsonb(p)";

/// The next receipt number of the project and year, a receipt row, and the
/// number on the payment. $1 payment, $2 receipt id. Test payments count in
/// a series of their own (`<prefix>/TEST/<year>/…`): they never take a
/// number of the real receipts.
const RECEIPT_SQL: &str = "\
WITH p AS (SELECT * FROM billing.payments WHERE id = $1::uuid), \
n AS ( \
    INSERT INTO billing.counters (project_id, name, value) \
    SELECT p.project_id, CASE WHEN p.mode = 'test' THEN 'test_receipt:' ELSE 'receipt:' END \
               || to_char(now() AT TIME ZONE 'UTC', 'YYYY'), 1 FROM p \
    ON CONFLICT (project_id, name) DO UPDATE SET value = billing.counters.value + 1 \
    RETURNING value \
), r AS ( \
    INSERT INTO billing.receipts (id, payment_id, project_id, kind, number, amount) \
    SELECT $2::uuid, p.id, p.project_id, 'receipt', \
           split_part(p.reference, '-', 1) || CASE WHEN p.mode = 'test' THEN '/TEST/' ELSE '/' END \
               || to_char(now() AT TIME ZONE 'UTC', 'YYYY') || '/' \
               || lpad(n.value::text, 6, '0'), \
           p.amount \
      FROM p, n \
    RETURNING number \
) \
UPDATE billing.payments SET receipt_number = r.number FROM r WHERE id = $1::uuid";

/// A `one_time` product's entitlement. $1 payment, $2 row id. Nothing for a
/// payment whose account ended (its user is the ending's key, no user).
const GRANT_ONE_TIME_SQL: &str = "\
INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source, source_id, expires_at) \
SELECT $2::uuid, p.project_id, p.environment_id, p.user_id, p.grants->>'entitlement', 'payment', p.id, \
       now() + make_interval(days => (p.grants->>'access_days')::integer) \
  FROM billing.payments p \
 WHERE p.id = $1::uuid AND p.user_id IS NOT NULL AND p.grants->>'entitlement' IS NOT NULL \
   AND EXISTS (SELECT 1 FROM auth.users u WHERE u.id = p.user_id) \
ON CONFLICT (source, source_id, entitlement) WHERE source_id IS NOT NULL DO NOTHING";

/// Starts or extends the subscription by one interval (from the old end
/// while it runs, from now once it expired), with its entitlement and the
/// event. $1 payment, $2 subscription id, $3 entitlement id, $4 event id.
const GRANT_SUBSCRIPTION_SQL: &str = "\
WITH p AS (SELECT * FROM billing.payments WHERE id = $1::uuid AND user_id IS NOT NULL \
             AND EXISTS (SELECT 1 FROM auth.users u WHERE u.id = billing.payments.user_id)), \
s AS ( \
    INSERT INTO billing.subscriptions (id, project_id, environment_id, user_id, product_id, status, interval, \
                                       grace_days, entitlement, current_period_end, last_payment_id) \
    SELECT $2::uuid, p.project_id, p.environment_id, p.user_id, p.product_id, 'active', p.grants->>'interval', \
           COALESCE((p.grants->>'grace_days')::integer, 0), p.grants->>'entitlement', \
           now() + ('1 ' || (p.grants->>'interval'))::interval, p.id \
      FROM p \
    ON CONFLICT (environment_id, user_id, product_id) DO UPDATE SET \
        current_period_end = CASE WHEN billing.subscriptions.status IN ('active', 'ending') \
                                  THEN billing.subscriptions.current_period_end \
                                  ELSE GREATEST(billing.subscriptions.current_period_end, now()) END \
                             + ('1 ' || EXCLUDED.interval)::interval, \
        status = 'active', reminders = 0, canceled_at = NULL, renewals = billing.subscriptions.renewals + 1, \
        last_payment_id = EXCLUDED.last_payment_id, interval = EXCLUDED.interval, \
        grace_days = EXCLUDED.grace_days, entitlement = EXCLUDED.entitlement, updated_at = now() \
    RETURNING *, (xmax = 0) AS created \
), e AS ( \
    INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source, source_id, \
                                      expires_at) \
    SELECT $3::uuid, s.project_id, s.environment_id, s.user_id, s.entitlement, 'subscription', s.id, \
           s.current_period_end + make_interval(days => s.grace_days) \
      FROM s \
    ON CONFLICT (source, source_id, entitlement) WHERE source_id IS NOT NULL \
    DO UPDATE SET expires_at = EXCLUDED.expires_at, revoked_at = NULL, updated_at = now() \
) \
INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
SELECT $4::uuid, CASE WHEN s.created THEN 'subscription.started' ELSE 'subscription.renewed' END, \
       s.project_id, s.environment_id, s.user_id, \
       jsonb_build_object('subscription', to_jsonb(s) - 'created' - 'reminders' - 'reminder_sent_at') \
  FROM s";

/// $1 payment, $2 paid amount delta, $3 paid count delta, $4 refunded
/// delta, $5 failed count delta.
const REVENUE_SQL: &str = "\
INSERT INTO billing.revenue_daily (environment_id, day, currency, mode, project_id, paid_amount, paid_count, \
                                   refunded_amount, failed_count) \
SELECT p.environment_id, (now() AT TIME ZONE 'UTC')::date, p.currency, p.mode, p.project_id, $2::bigint, \
       $3::bigint, $4::bigint, $5::bigint \
  FROM billing.payments p WHERE p.id = $1::uuid \
ON CONFLICT (environment_id, day, currency, mode) DO UPDATE SET \
    paid_amount = billing.revenue_daily.paid_amount + EXCLUDED.paid_amount, \
    paid_count = billing.revenue_daily.paid_count + EXCLUDED.paid_count, \
    refunded_amount = billing.revenue_daily.refunded_amount + EXCLUDED.refunded_amount, \
    failed_count = billing.revenue_daily.failed_count + EXCLUDED.failed_count";

/// $1 event row id, $2 payment, $3 source, $4 status, $5 detail.
const EVENT_SQL: &str = "\
INSERT INTO billing.payment_events (id, payment_id, source, status, detail) \
VALUES ($1::uuid, $2::uuid, $3, $4, left($5, 300))";

/// $1 payment, $2 outbox id, $3 event type.
const OUTBOX_SQL: &str = concat!(
    "INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
     SELECT $2::uuid, $3, p.project_id, p.environment_id, p.user_id, jsonb_build_object('payment', ",
    payment_json!(),
    ") FROM billing.payments p WHERE p.id = $1::uuid"
);

/// To the customer's address, or the user's. $1 payment, $2 mail id,
/// $3 kind, $4 subject, $5 body.
const MAIL_SQL: &str = "\
INSERT INTO billing.mail_queue (id, project_id, kind, recipient, subject, body_text) \
SELECT $2::uuid, p.project_id, $3, COALESCE(p.customer_email, u.email), $4, $5 \
  FROM billing.payments p LEFT JOIN auth.users u ON u.id = p.user_id \
 WHERE p.id = $1::uuid AND COALESCE(p.customer_email, u.email) IS NOT NULL";

/// Marks the payment paid and writes everything that follows, in one
/// transaction (checkout step 5). `None`: it was paid already (or is not
/// in a status that can be paid): nothing was written.
///
/// A top-up whose user or ledger no longer exists is still marked paid
/// (the money moved); the timeline says that nothing was credited.
pub async fn settle(
    conn: &mut Conn,
    id: Uuid,
    cause: &Cause<'_>,
    mail: Option<&Mail<'_>>,
    money: ledger::Money,
) -> AppResult<Option<PaymentRow>> {
    let review = cause.review.map(serde_json::to_string).transpose().map_err(AppError::internal)?;
    let opened = conn
        .run(&[statement(BEGIN, Vec::new()), statement(MARK_PAID_SQL, params![id, cause.payment_ref, review])])
        .await;
    let marked: Option<PaymentRow> = match opened {
        Ok(results) => results.last().map(rows::<PaymentRow>).transpose()?.and_then(|mut r| r.pop()),
        Err(err) => {
            abort(conn).await;
            return Err(err.into());
        }
    };
    let Some(row) = marked else {
        abort(conn).await;
        return Ok(None);
    };
    let mut detail = cause.detail.map(str::to_owned);
    // The balance first: it is the one step that can refuse.
    if row.kind == ProductKind::TopUp {
        let credited = match (&row.grants.ledger, row.grants.credit, row.user_id) {
            (Some(name), Some(credit), Some(user_id)) if credit > 0 => {
                // A savepoint: a refusal must not take the payment with it.
                conn.run(&[statement("SAVEPOINT top_up", Vec::new())]).await?;
                let origin = Origin::Payment(row.id);
                let reason = format!("Top-up {}", row.reference);
                let posted = ledger::post(
                    conn,
                    &Post {
                        ledger: name,
                        user_id,
                        direction: Direction::Credit,
                        amount: credit,
                        floor: None,
                        origin: &origin,
                        idempotency_key: "",
                        reason: &reason,
                        reference: Some(&row.reference),
                        payment_id: Some(row.id),
                        emit: true,
                        named_in: None,
                        money,
                    },
                )
                .await;
                match posted {
                    Ok(_) => true,
                    Err(err) => {
                        tracing::error!(payment = %row.id, error = %err, "paid top-up could not be credited");
                        if conn.run(&[statement("ROLLBACK TO SAVEPOINT top_up", Vec::new())]).await.is_err() {
                            return Err(err);
                        }
                        false
                    }
                }
            }
            _ => false,
        };
        if !credited {
            detail = Some("paid, but the balance was not credited: the user or the ledger no longer exists".to_owned());
        }
    }
    // Paid after its account ended: the payment is under the ending's key, and nothing is granted to it.
    if let (ProductKind::OneTime | ProductKind::Subscription, Some(user_id)) = (row.kind, row.user_id)
        && !user_exists(conn, user_id).await?
    {
        detail = Some("paid, but nothing was granted: the account no longer exists".to_owned());
    }
    let mut statements = vec![statement(RECEIPT_SQL, params![row.id, Uuid::now_v7()])];
    match row.kind {
        ProductKind::OneTime => statements.push(statement(GRANT_ONE_TIME_SQL, params![row.id, Uuid::now_v7()])),
        ProductKind::Subscription => statements
            .push(statement(GRANT_SUBSCRIPTION_SQL, params![row.id, Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()])),
        ProductKind::TopUp => {}
    }
    statements.push(statement(REVENUE_SQL, params![row.id, row.amount, 1i64, 0i64, 0i64]));
    statements.push(statement(EVENT_SQL, params![Uuid::now_v7(), row.id, cause.source, "paid", detail]));
    statements.push(statement(OUTBOX_SQL, params![row.id, Uuid::now_v7(), "payment.paid"]));
    if let Some(mail) = mail {
        statements.push(statement(MAIL_SQL, params![row.id, Uuid::now_v7(), "receipt", mail.subject, mail.body]));
    }
    statements.push(statement("SELECT to_jsonb(p) FROM billing.payments p WHERE p.id = $1::uuid", params![row.id]));
    statements.push(statement(COMMIT, Vec::new()));
    match conn.run(&statements).await {
        Ok(results) => {
            let read = results.len().checked_sub(2).and_then(|i| results.get(i));
            let paid = read.map(rows::<PaymentRow>).transpose()?.and_then(|mut r| r.pop());
            Ok(Some(paid.unwrap_or(row)))
        }
        Err(err) => {
            abort(conn).await;
            Err(err.into())
        }
    }
}

/// `pending` or `awaiting_review` → `failed` or `expired`, with the
/// timeline row, the event and the day's count. `None`: not open any more.
pub async fn close(
    conn: &mut Conn,
    id: Uuid,
    status: PaymentStatus,
    cause: &Cause<'_>,
) -> AppResult<Option<PaymentRow>> {
    let (event, failed) = match status {
        PaymentStatus::Failed => ("payment.failed", 1i64),
        PaymentStatus::Expired => ("payment.expired", 0i64),
        _ => return Err(AppError::internal("a payment closes as failed or expired")),
    };
    let review = cause.review.map(serde_json::to_string).transpose().map_err(AppError::internal)?;
    let results = conn
        .run(&[
            statement(
                "UPDATE billing.payments p SET status = $2, updated_at = now(), review = COALESCE($3::jsonb, p.review) \
                  WHERE p.id = $1::uuid AND p.status IN ('pending', 'awaiting_review') \
                    AND ($3::jsonb IS NULL OR p.status = 'awaiting_review') \
                 RETURNING to_jsonb(p)",
                params![id, status, review],
            ),
            // The rest only when the row moved just now, in this transaction.
            statement(
                "INSERT INTO billing.payment_events (id, payment_id, source, status, detail) \
                 SELECT $1::uuid, p.id, $3, $4, left($5, 300) FROM billing.payments p \
                  WHERE p.id = $2::uuid AND p.status = $4 AND p.xmin::text = pg_current_xact_id()::xid::text",
                params![Uuid::now_v7(), id, cause.source, status, cause.detail],
            ),
            statement(
                concat!(
                    "INSERT INTO billing.outbox (id, type, project_id, environment_id, user_id, payload) \
                     SELECT $2::uuid, $3, p.project_id, p.environment_id, p.user_id, jsonb_build_object('payment', ",
                    payment_json!(),
                    ") FROM billing.payments p \
                      WHERE p.id = $1::uuid AND p.status = $4 AND p.xmin::text = pg_current_xact_id()::xid::text"
                ),
                params![id, Uuid::now_v7(), event, status],
            ),
            statement(
                "INSERT INTO billing.revenue_daily (environment_id, day, currency, mode, project_id, failed_count) \
                 SELECT p.environment_id, (now() AT TIME ZONE 'UTC')::date, p.currency, p.mode, p.project_id, 1 \
                   FROM billing.payments p \
                  WHERE p.id = $1::uuid AND $2::bigint = 1 AND p.status = 'failed' \
                    AND p.xmin::text = pg_current_xact_id()::xid::text \
                 ON CONFLICT (environment_id, day, currency, mode) \
                 DO UPDATE SET failed_count = billing.revenue_daily.failed_count + 1",
                params![id, failed],
            ),
        ])
        .await?;
    Ok(results.first().map(rows::<PaymentRow>).transpose()?.and_then(|mut r| r.pop()))
}

/// What a refund changed.
#[derive(Clone, Debug)]
pub struct Refunded {
    pub payment: PaymentRow,
    pub refund_id: Uuid,
    /// This refund's amount (the difference to what was refunded before).
    pub amount: i64,
    pub credit_note: Option<String>,
    /// Ledger units taken back from a top-up.
    pub clawed_back: i64,
}

/// A credit note with the next number, and the refund row; a test payment's
/// in the test series (`<prefix>/TEST/CN/<year>/…`).
/// $1 payment, $2 note id, $3 refund id, $4 amount, $5 reason, $6 source,
/// $7 request key.
const CREDIT_NOTE_SQL: &str = "\
WITH p AS (SELECT * FROM billing.payments WHERE id = $1::uuid), \
n AS ( \
    INSERT INTO billing.counters (project_id, name, value) \
    SELECT p.project_id, CASE WHEN p.mode = 'test' THEN 'test_credit_note:' ELSE 'credit_note:' END \
               || to_char(now() AT TIME ZONE 'UTC', 'YYYY'), 1 FROM p \
    ON CONFLICT (project_id, name) DO UPDATE SET value = billing.counters.value + 1 \
    RETURNING value \
), r AS ( \
    INSERT INTO billing.receipts (id, payment_id, project_id, kind, number, amount, receipt_id) \
    SELECT $2::uuid, p.id, p.project_id, 'credit_note', \
           split_part(p.reference, '-', 1) || CASE WHEN p.mode = 'test' THEN '/TEST/CN/' ELSE '/CN/' END \
               || to_char(now() AT TIME ZONE 'UTC', 'YYYY') || '/' \
               || lpad(n.value::text, 6, '0'), \
           $4::bigint, \
           (SELECT o.id FROM billing.receipts o WHERE o.payment_id = p.id AND o.kind = 'receipt' LIMIT 1) \
      FROM p, n \
    RETURNING number \
) \
INSERT INTO billing.refunds (id, payment_id, amount, reason, source, request_key, credit_note) \
SELECT $3::uuid, $1::uuid, $4::bigint, left($5, 200), $6, $7, r.number FROM r \
RETURNING jsonb_build_object('credit_note', credit_note)";

/// A refund of the whole payment ends what it granted: the payment's own
/// entitlement, and one interval of the subscription it paid.
const REVOKE_SQL: &str = "\
WITH p AS (SELECT * FROM billing.payments WHERE id = $1::uuid), \
own AS ( \
    UPDATE billing.entitlements e SET revoked_at = now(), reason = 'payment refunded', updated_at = now() \
      FROM p WHERE e.source = 'payment' AND e.source_id = p.id AND e.revoked_at IS NULL \
), s AS ( \
    UPDATE billing.subscriptions s \
       SET current_period_end = GREATEST(now(), s.current_period_end - ('1 ' || s.interval)::interval), \
           updated_at = now() \
      FROM p \
     WHERE p.kind = 'subscription' AND s.environment_id = p.environment_id AND s.user_id = p.user_id \
       AND s.product_id = p.product_id \
    RETURNING s.id, s.current_period_end, s.grace_days \
) \
UPDATE billing.entitlements e SET expires_at = s.current_period_end + make_interval(days => s.grace_days), \
       updated_at = now() \
  FROM s WHERE e.source = 'subscription' AND e.source_id = s.id";

/// Records a refund (BL "Refunds"): `total` is everything refunded so far
/// as the provider reports it (or the old total plus an admin's amount).
/// `None` when there is nothing new. Entitlements and the subscription
/// period end on a full refund; a top-up's credit is taken back in
/// proportion (the balance may go below its floor for that entry only).
pub async fn refund(
    conn: &mut Conn,
    id: Uuid,
    total: i64,
    cause: &Cause<'_>,
    request_key: Option<&str>,
    mail: Option<&Mail<'_>>,
    money: ledger::Money,
) -> AppResult<Option<Refunded>> {
    let opened = conn
        .run(&[
            statement(BEGIN, Vec::new()),
            statement("SELECT to_jsonb(p) FROM billing.payments p WHERE p.id = $1::uuid FOR UPDATE", params![id]),
        ])
        .await;
    let locked: Option<PaymentRow> = match opened {
        Ok(results) => results.last().map(rows::<PaymentRow>).transpose()?.and_then(|mut r| r.pop()),
        Err(err) => {
            abort(conn).await;
            return Err(err.into());
        }
    };
    let total = locked.as_ref().map_or(0, |row| total.min(row.amount));
    let row = match locked {
        Some(row)
            if matches!(row.status, PaymentStatus::Paid | PaymentStatus::PartiallyRefunded)
                && total > row.refunded_amount =>
        {
            row
        }
        _ => {
            abort(conn).await;
            return Ok(None);
        }
    };
    let amount = total - row.refunded_amount;
    let full = total >= row.amount;
    let refund_id = Uuid::now_v7();
    let outcome: AppResult<(Option<String>, i64, Option<PaymentRow>)> = async {
        // The claw-back of a top-up, in proportion to what is refunded now.
        let mut clawed_back = 0;
        // Units of a top-up the refund could not take back: the history says so.
        let mut not_taken_back: Option<i64> = None;
        if let (ProductKind::TopUp, Some(name), Some(credit), Some(user_id)) =
            (row.kind, &row.grants.ledger, row.grants.credit, row.user_id)
        {
            let units = if full {
                // The rest: what earlier partial refunds did not take.
                let before = i128::from(credit) * i128::from(row.refunded_amount) / i128::from(row.amount);
                i64::try_from(i128::from(credit) - before).unwrap_or(0)
            } else {
                i64::try_from(i128::from(credit) * i128::from(amount) / i128::from(row.amount)).unwrap_or(0)
            };
            if units > 0 {
                let user_id = claw_back_user(conn, row.id, name, user_id, money).await?;
                conn.run(&[statement("SAVEPOINT claw_back", Vec::new())]).await?;
                let origin = Origin::Refund(refund_id);
                let reason = format!("Refund of {}", row.reference);
                let posted = ledger::post(
                    conn,
                    &Post {
                        ledger: name,
                        user_id,
                        direction: Direction::Debit,
                        amount: units,
                        floor: None,
                        origin: &origin,
                        idempotency_key: "",
                        reason: &reason,
                        reference: Some(&row.reference),
                        payment_id: Some(row.id),
                        emit: true,
                        named_in: None,
                        money,
                    },
                )
                .await;
                match posted {
                    Ok(_) => clawed_back = units,
                    Err(err) => {
                        tracing::error!(payment = %row.id, error = %err, "refunded top-up could not be debited");
                        conn.run(&[statement("ROLLBACK TO SAVEPOINT claw_back", Vec::new())]).await?;
                        not_taken_back = Some(units);
                    }
                }
            }
        } else if let (ProductKind::TopUp, Some(_), Some(credit), None) =
            (row.kind, &row.grants.ledger, row.grants.credit, row.user_id)
            && credit > 0
        {
            not_taken_back = Some(credit);
        }
        let status = if full { PaymentStatus::Refunded } else { PaymentStatus::PartiallyRefunded };
        let mut statements = vec![
            statement(
                "UPDATE billing.payments SET refunded_amount = $2::bigint, status = $3, updated_at = now(), \
                        provider_payment_ref = COALESCE(provider_payment_ref, $4) WHERE id = $1::uuid",
                params![row.id, total, status, cause.payment_ref],
            ),
            statement(
                CREDIT_NOTE_SQL,
                params![row.id, Uuid::now_v7(), refund_id, amount, cause.detail, refund_source(cause), request_key],
            ),
        ];
        if full {
            statements.push(statement(REVOKE_SQL, params![row.id]));
        }
        statements.push(statement(REVENUE_SQL, params![row.id, 0i64, 0i64, amount, 0i64]));
        let mut line = match cause.detail {
            Some(detail) => format!("refunded {amount}: {detail}"),
            None => format!("refunded {amount}"),
        };
        if not_taken_back.is_some() {
            line.push_str("; no credit was taken back: the user or the ledger no longer exists");
        }
        statements.push(statement(EVENT_SQL, params![Uuid::now_v7(), row.id, cause.source, status, line]));
        statements.push(statement(OUTBOX_SQL, params![row.id, Uuid::now_v7(), "payment.refunded"]));
        if let Some(mail) = mail {
            statements
                .push(statement(MAIL_SQL, params![row.id, Uuid::now_v7(), "credit_note", mail.subject, mail.body]));
        }
        statements.push(statement("SELECT to_jsonb(p) FROM billing.payments p WHERE p.id = $1::uuid", params![row.id]));
        statements.push(statement(COMMIT, Vec::new()));
        let results = conn.run(&statements).await?;
        #[derive(Deserialize)]
        struct Note {
            credit_note: Option<String>,
        }
        let note = results.get(1).map(rows::<Note>).transpose()?.and_then(|mut r| r.pop());
        let read = results.len().checked_sub(2).and_then(|i| results.get(i));
        let payment = read.map(rows::<PaymentRow>).transpose()?.and_then(|mut r| r.pop());
        Ok((note.and_then(|n| n.credit_note), clawed_back, payment))
    }
    .await;
    match outcome {
        Ok((credit_note, clawed_back, payment)) => {
            Ok(Some(Refunded { payment: payment.unwrap_or(row), refund_id, amount, credit_note, clawed_back }))
        }
        Err(err) => {
            abort(conn).await;
            Err(err)
        }
    }
}

/// Whether the user is still there (an ended account's rows are under a key
/// that names no user).
async fn user_exists(conn: &mut Conn, user_id: Uuid) -> Result<bool, DbError> {
    #[derive(Deserialize)]
    struct Found {
        found: bool,
    }
    let found: Vec<Found> = conn
        .query(
            "SELECT jsonb_build_object('found', EXISTS (SELECT 1 FROM auth.users u WHERE u.id = $1::uuid))",
            params![user_id],
        )
        .await?;
    Ok(found.first().is_some_and(|f| f.found))
}

/// Whose balance a top-up's refund takes back (billing.md "Refunds"). On a
/// workspace ledger: the user its own credit went to (`pay:<payment>`), while
/// they exist, since a shared balance stays with the person when the account
/// leaves or ends; otherwise, and on a project's own ledger, the payment's.
async fn claw_back_user(
    conn: &mut Conn,
    payment_id: Uuid,
    ledger: &str,
    payment_user: Uuid,
    money: ledger::Money,
) -> Result<Uuid, DbError> {
    if !money.is_real() {
        return Ok(payment_user);
    }
    #[derive(Deserialize)]
    struct Found {
        user_id: Uuid,
    }
    let found: Vec<Found> = conn
        .query(
            "SELECT jsonb_build_object('user_id', coalesce( \
                (SELECT e.user_id FROM ledger.entries e \
                   JOIN ledger.definitions d ON d.name = e.ledger AND d.scope = 'workspace' \
                   JOIN auth.users u ON u.id = e.user_id \
                  WHERE e.idempotency_key = $1 AND e.ledger = $2 AND e.direction = 'credit'), \
                $3::uuid))",
            params![Origin::Payment(payment_id).key(""), ledger, payment_user],
        )
        .await?;
    Ok(found.first().map_or(payment_user, |f| f.user_id))
}

fn refund_source(cause: &Cause<'_>) -> &'static str {
    if cause.source == "admin" { "admin" } else { "provider" }
}

/// The refund an admin's request with this key already made.
pub async fn refund_by_key(conn: &mut Conn, payment_id: Uuid, request_key: &str) -> Result<Option<i64>, DbError> {
    #[derive(Deserialize)]
    struct Row {
        amount: i64,
    }
    Ok(conn
        .query_opt::<Row>(
            "SELECT jsonb_build_object('amount', r.amount) FROM billing.refunds r \
              WHERE r.payment_id = $1::uuid AND r.request_key = $2",
            params![payment_id, request_key],
        )
        .await?
        .map(|row| row.amount))
}

/// Stores a provider notification once; `false` when it was seen before.
pub async fn remember_event(
    conn: &mut Conn,
    connection_id: Uuid,
    event_key: &str,
    payment_id: Option<Uuid>,
) -> Result<bool, DbError> {
    Ok(conn
        .execute(
            "INSERT INTO billing.provider_events (connection_id, event_key, payment_id) \
             VALUES ($1::uuid, left($2, 300), $3::uuid) ON CONFLICT DO NOTHING",
            params![connection_id, event_key, payment_id],
        )
        .await?
        > 0)
}

/// Whether this notification was applied before.
pub async fn seen_event(conn: &mut Conn, connection_id: Uuid, event_key: &str) -> Result<bool, DbError> {
    Ok(conn
        .query_opt::<Value>(
            "SELECT jsonb_build_object('seen', true) FROM billing.provider_events e \
              WHERE e.connection_id = $1::uuid AND e.event_key = left($2, 300)",
            params![connection_id, event_key],
        )
        .await?
        .is_some())
}

/// A credit note of a payment.
#[derive(Clone, Debug, Deserialize)]
pub struct CreditNoteRow {
    pub number: String,
    pub amount: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The payment's credit notes, oldest first.
pub async fn credit_notes(conn: &mut Conn, payment_id: Uuid) -> Result<Vec<CreditNoteRow>, DbError> {
    conn.query(
        "SELECT jsonb_build_object('number', r.number, 'amount', r.amount, 'created_at', r.created_at) \
           FROM billing.receipts r WHERE r.payment_id = $1::uuid AND r.kind = 'credit_note' ORDER BY r.id LIMIT 100",
        params![payment_id],
    )
    .await
}

/// The address of a user of the workspace now.
pub async fn user_email(conn: &mut Conn, user_id: Uuid) -> Result<Option<String>, DbError> {
    #[derive(Deserialize)]
    struct Row {
        email: Option<String>,
    }
    Ok(conn
        .query_opt::<Row>(
            "SELECT jsonb_build_object('email', u.email) FROM auth.users u WHERE u.id = $1::uuid",
            params![user_id],
        )
        .await?
        .and_then(|row| row.email))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_read_as_postgres_writes_them() {
        let json = serde_json::json!({
            "id": "0199c1b0-0000-7000-8000-000000000001", "project_id": "0199c1b0-0000-7000-8000-000000000002",
            "environment_id": "0199c1b0-0000-7000-8000-000000000003", "reference": "ACME-000001",
            "status": "awaiting_review", "mode": "live", "amount": 150000, "unique_code": 417,
            "refunded_amount": 0, "currency": "IDR", "method": "manual_transfer", "provider": "manual",
            "connection_id": null, "provider_ref": null, "provider_payment_ref": null,
            "instructions": { "bank": "BCA", "account_number": "123" },
            "product_id": "0199c1b0-0000-7000-8000-000000000004", "product_key": "pro", "product_name": "Pro",
            "kind": "subscription", "price_version": 2,
            "grants": { "entitlement": "pro", "interval": "month", "grace_days": 3 },
            "user_id": null, "customer_email": "a@example.com", "customer_name": null, "metadata": { "k": 1 },
            "success_url": null, "cancel_url": null,
            "proofs": [{ "key": "p/1", "content_type": "image/png", "size": 10, "at": "2026-12-13T01:02:03Z" }],
            "receipt_number": null, "review": null, "idempotency_key": null, "request_hash": "\\xabcd",
            "created_at": "2026-12-13T01:02:03.123456+00:00", "updated_at": "2026-12-13T01:02:03.123456+00:00",
            "expires_at": "2026-12-14T01:02:03.123456+00:00", "paid_at": null, "checked_at": null
        });
        let row: PaymentRow = serde_json::from_str(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(row.payable(), 150_417);
        assert_eq!((row.metadata.get(), row.renews()), (r#"{"k":1}"#, false));
        let renewal = RawValue::from_string(r#"{"renewal_of": "0199c1b0-0000-7000-8000-000000000005"}"#.to_owned());
        assert!(PaymentRow { metadata: renewal.unwrap_or_default(), ..row.clone() }.renews());
        assert_eq!(row.grants.interval, Some(Interval::Month));
        assert_eq!(row.grants.grace_days, 3);
        let api = Payment::from(&row);
        assert!(api.has_proof);
        let text = serde_json::to_value(&api).unwrap_or_default();
        assert_eq!(text["status"], "awaiting_review");
        assert_eq!(text["paid_at"], Value::Null);
        assert!(text.get("grants").is_none() && text.get("instructions").is_none());
    }

    #[test]
    fn search_is_a_prefix() {
        assert_eq!(like_prefix("ACME-1"), "ACME-1%");
        assert_eq!(like_prefix("50%_a\\"), "50\\%\\_a\\\\%");
    }
}
