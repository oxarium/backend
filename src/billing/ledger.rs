//! Balances (billing.md "Ledger"): the Workspace DB side.
//!
//! An operation is one round trip and one implicit transaction: the entry is
//! inserted under its idempotency key and the balance moves with
//! `balance + delta` under the row lock, checked against the floor. Two
//! requests with the same key cannot both insert (unique index): the loser's
//! whole transaction rolls back, and it is answered from the winner's entry.
//! Nothing is ever read into the application, changed and written back.

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::model::Direction;
use crate::crypto::sha256;
use crate::enduser::users::{self, ACCOUNT_ID, IN_VIEW};
use crate::error::{AppError, AppResult};
use crate::params;
use crate::wsdb::{Conn, DbError, rows, statement};

pub const REASON_MAX: usize = 200;
pub const REFERENCE_MAX: usize = 100;
/// `Idempotency-Key`: 8–100 characters.
pub const KEY_MIN: usize = 8;
pub const KEY_MAX: usize = 100;

/// Who asks: the namespace of the idempotency key, and what the entry records.
#[derive(Clone, Debug)]
pub enum Origin {
    /// A project backend through the server API.
    Project(Uuid),
    /// A workspace admin (`adjust`), by display name.
    Admin(String),
    /// A paid top-up.
    Payment(Uuid),
    /// A refunded top-up.
    Refund(Uuid),
}

impl Origin {
    /// The stored key: a caller cannot occupy another caller's keys.
    pub fn key(&self, idempotency_key: &str) -> String {
        match self {
            Self::Project(project_id) => format!("p:{}:{idempotency_key}", project_id.simple()),
            Self::Admin(_) => format!("adm:{idempotency_key}"),
            Self::Payment(payment_id) => format!("pay:{}", payment_id.simple()),
            Self::Refund(refund_id) => format!("ref:{}", refund_id.simple()),
        }
    }

    fn actor(&self) -> &str {
        match self {
            Self::Project(_) => "project backend",
            Self::Admin(name) => name,
            Self::Payment(_) | Self::Refund(_) => "payment",
        }
    }

    fn project_id(&self) -> Option<Uuid> {
        match self {
            Self::Project(project_id) => Some(*project_id),
            _ => None,
        }
    }
}

/// One credit or debit.
#[derive(Clone, Debug)]
pub struct Post<'a> {
    pub ledger: &'a str,
    pub user_id: Uuid,
    pub direction: Direction,
    /// `> 0`.
    pub amount: i64,
    /// The lowest balance a debit may leave; `None`: no floor (a refunded
    /// top-up may take the balance below it, and the entry says so).
    pub floor: Option<i64>,
    pub origin: &'a Origin,
    /// The caller's `Idempotency-Key` (ignored for payments and refunds).
    pub idempotency_key: &'a str,
    pub reason: &'a str,
    pub reference: Option<&'a str>,
    pub payment_id: Option<Uuid>,
    /// Write `ledger.credited` / `ledger.debited` for the projects' webhooks.
    pub emit: bool,
    /// The project whose account `user_id` is (the server API); `None`:
    /// `user_id` is the person's (admins, payments). The entry answered
    /// names the same id that was sent.
    pub named_in: Option<Uuid>,
}

/// An entry as the Workspace DB stores it.
#[derive(Clone, Debug, Deserialize)]
pub struct EntryRow {
    pub id: Uuid,
    pub ledger: String,
    pub user_id: Uuid,
    pub direction: Direction,
    pub amount: i64,
    pub balance_after: i64,
    #[serde(default)]
    pub request_hash: String,
    /// Null where the project reading did not make the entry (also
    /// `reference`, `payment_id`, `project_id` and `actor`).
    pub reason: Option<String>,
    pub reference: Option<String>,
    pub payment_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub actor: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// The user's address now (lists of the control-plane API).
    #[serde(default)]
    pub email: Option<String>,
}

/// `LedgerEntry` of the contract.
#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub id: Uuid,
    pub ledger: String,
    pub user_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<Option<String>>,
    pub direction: Direction,
    pub amount: i64,
    pub balance_after: i64,
    pub reason: Option<String>,
    pub reference: Option<String>,
    pub payment_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub actor: Option<String>,
    pub replayed: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Entry {
    /// `with_email`: the control-plane API names the user's address (null
    /// for an erased user); the server API leaves the field out.
    pub fn from_row(row: EntryRow, replayed: bool, with_email: bool) -> Self {
        Self {
            id: row.id,
            ledger: row.ledger,
            user_id: row.user_id,
            email: with_email.then_some(row.email),
            direction: row.direction,
            amount: row.amount,
            balance_after: row.balance_after,
            reason: row.reason,
            reference: row.reference,
            payment_id: row.payment_id,
            project_id: row.project_id,
            actor: row.actor,
            replayed,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug)]
pub enum Outcome {
    Applied(EntryRow),
    /// The same key with the same parameters: the first result.
    Replayed(EntryRow),
}

impl Outcome {
    pub fn replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }

    pub fn into_row(self) -> EntryRow {
        match self {
            Self::Applied(row) | Self::Replayed(row) => row,
        }
    }
}

/// What makes two requests "the same" under one key.
fn request_hash(post: &Post<'_>) -> String {
    let text = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        post.ledger,
        post.user_id,
        post.direction,
        post.amount,
        post.reason,
        post.reference.unwrap_or("")
    );
    data_encoding::HEXLOWER.encode(&sha256(text.as_bytes()))
}

/// Creates the account at zero when the operation would be valid on a zero
/// balance (a credit, or a debit the floor allows) and the key is new.
/// $1 ledger, $2 user, $3 key, $4 the project that names `$2` (null: a person).
static OPEN_ACCOUNT_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO ledger.accounts (ledger, user_id, balance) \
         SELECT $1, w.id, 0 FROM (SELECT {} AS id) w \
          WHERE EXISTS (SELECT 1 FROM auth.users u WHERE u.id = w.id) \
            AND NOT EXISTS (SELECT 1 FROM ledger.entries e WHERE e.idempotency_key = $3) \
         ON CONFLICT (ledger, user_id) DO NOTHING",
        users::person_named("$4::uuid", "$2::uuid")
    )
});

/// $1 key, $2 ledger, $3 user, $4 delta, $5 floor (NULL: none), $6 entry id,
/// $7 direction, $8 request hash, $9 reason, $10 reference, $11 payment,
/// $12 project, $13 actor, $14 emit, $15 event id, $16 the project that
/// names `$3` (null: a person).
static POST_SQL: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH who AS (SELECT {} AS id), existing AS ( \
    SELECT to_jsonb(e) AS j FROM ledger.entries e WHERE e.idempotency_key = $1 \
), moved AS ( \
    UPDATE ledger.accounts a SET balance = a.balance + $4::bigint, updated_at = now() \
     WHERE a.ledger = $2 AND a.user_id = (SELECT id FROM who) \
       AND NOT EXISTS (SELECT 1 FROM existing) \
       AND ($4::bigint > 0 OR $5::bigint IS NULL OR a.balance + $4::bigint >= $5::bigint) \
    RETURNING a.balance \
), entry AS ( \
    INSERT INTO ledger.entries (id, ledger, user_id, direction, amount, balance_after, idempotency_key, \
                                request_hash, reason, reference, payment_id, project_id, actor, forced) \
    SELECT $6::uuid, $2, (SELECT id FROM who), $7, abs($4::bigint), moved.balance, $1, decode($8, 'hex'), $9, $10, \
           $11::uuid, $12::uuid, $13, $5::bigint IS NULL AND $4::bigint < 0 \
      FROM moved \
    RETURNING * \
), event AS ( \
    INSERT INTO billing.outbox (id, type, project_id, user_id, payload) \
    SELECT $15::uuid, 'ledger.' || CASE WHEN e.direction = 'credit' THEN 'credited' ELSE 'debited' END, \
           NULL, e.user_id, \
           jsonb_build_object('entry', to_jsonb(e) - 'request_hash' - 'idempotency_key' - 'forced', \
                              'origin_project_id', e.project_id) \
      FROM entry e WHERE $14::boolean \
) \
SELECT jsonb_build_object( \
    'entry', (SELECT to_jsonb(e) || {named} FROM entry e), \
    'existing', (SELECT j || {named} FROM existing), \
    'user', EXISTS (SELECT 1 FROM auth.users u WHERE u.id = (SELECT id FROM who)), \
    'email', (SELECT u.email FROM auth.users u WHERE u.id = (SELECT id FROM who)), \
    'balance', (SELECT a.balance FROM ledger.accounts a WHERE a.ledger = $2 AND a.user_id = (SELECT id FROM who)))",
        users::person_named("$16::uuid", "$3::uuid"),
        named = "CASE WHEN $16::uuid IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('user_id', $3::uuid) END",
    )
});

#[derive(Deserialize)]
struct Posted {
    entry: Option<EntryRow>,
    existing: Option<EntryRow>,
    user: bool,
    email: Option<String>,
    balance: Option<i64>,
}

fn replay(existing: EntryRow, hash: &str) -> AppResult<Outcome> {
    // `to_jsonb(bytea)` is `\x<hex>`.
    if existing.request_hash.strip_prefix("\\x") == Some(hash) {
        Ok(Outcome::Replayed(existing))
    } else {
        Err(AppError::idempotency_key_reused())
    }
}

/// Applies one credit or debit (see the module text).
///
/// - `404 not_found`: no such user in the workspace, or the ledger is gone.
/// - `409 insufficient_balance` (with the balance): a debit below the floor.
/// - `409 idempotency_key_reused`: the key was used with other parameters.
pub async fn post(conn: &mut Conn, post: &Post<'_>) -> AppResult<Outcome> {
    let key = post.origin.key(post.idempotency_key);
    let hash = request_hash(post);
    let delta = match post.direction {
        Direction::Credit => post.amount,
        Direction::Debit => -post.amount,
    };
    let entry_id = Uuid::now_v7();
    let event_id = Uuid::now_v7();
    let valid_on_zero = delta > 0 || post.floor.is_none_or(|floor| delta >= floor);
    // A concurrent request with the same key can win the insert between our
    // snapshot and our insert: the statement fails as a whole (nothing of
    // ours is kept), and the second look finds the winner's entry.
    for attempt in 0..2 {
        let post_statement = statement(
            &POST_SQL,
            params![
                key,
                post.ledger,
                post.user_id,
                delta,
                post.floor,
                entry_id,
                post.direction,
                hash,
                post.reason,
                post.reference,
                post.payment_id,
                post.origin.project_id(),
                post.origin.actor(),
                post.emit,
                event_id,
                post.named_in
            ],
        );
        let result = if valid_on_zero {
            let open = statement(&OPEN_ACCOUNT_SQL, params![post.ledger, post.user_id, key, post.named_in]);
            conn.run(&[open, post_statement]).await
        } else {
            conn.run(&[post_statement]).await
        };
        let results = match result {
            Ok(results) => results,
            Err(err) if attempt == 0 && err.unique_violation() == Some("entries_idempotency_key") => continue,
            // The ledger was deleted between the definition lookup and here.
            Err(err) if err.sqlstate() == Some("23503") => return Err(AppError::not_found()),
            Err(err) if err.sqlstate() == Some("22003") => {
                return Err(AppError::conflict(
                    crate::error::ErrorCode::Conflict,
                    "The balance would leave the range of a 64-bit integer.",
                ));
            }
            Err(err) => return Err(err.into()),
        };
        let posted: Posted = results
            .last()
            .map(rows::<Posted>)
            .transpose()?
            .and_then(|mut rows| rows.pop())
            .ok_or_else(|| DbError::Decode("ledger post answered no row".into()))?;
        return match posted {
            Posted { entry: Some(entry), email, .. } => Ok(Outcome::Applied(EntryRow { email, ..entry })),
            Posted { existing: Some(existing), email, .. } => replay(EntryRow { email, ..existing }, &hash),
            Posted { user: false, .. } => Err(AppError::not_found().with_detail("No such user in this workspace.")),
            Posted { balance, .. } => Err(AppError::insufficient_balance(balance.unwrap_or(0))),
        };
    }
    Err(AppError::internal("ledger post: idempotency race did not settle"))
}

/// Keeps the Workspace DB's copy of a definition (created or re-created).
pub async fn put_definition(conn: &mut Conn, name: &str, scope: &str, project_id: Option<Uuid>) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO ledger.definitions (name, scope, project_id) VALUES ($1, $2, $3::uuid) \
         ON CONFLICT (name) DO UPDATE SET scope = EXCLUDED.scope, project_id = EXCLUDED.project_id",
        params![name, scope, project_id],
    )
    .await
    .map(|_| ())
}

/// Removes the copy unless the ledger has entries; `false`: it has.
pub async fn delete_definition(conn: &mut Conn, name: &str) -> Result<bool, DbError> {
    let statements = [
        statement(
            "DELETE FROM ledger.accounts a WHERE a.ledger = $1 \
               AND NOT EXISTS (SELECT 1 FROM ledger.entries e WHERE e.ledger = $1)",
            params![name],
        ),
        statement("DELETE FROM ledger.definitions d WHERE d.name = $1", params![name]),
    ];
    match conn.run(&statements).await {
        Ok(_) => Ok(true),
        // Entries (or accounts with entries) still reference it.
        Err(err) if err.sqlstate() == Some("23503") => Ok(false),
        Err(err) => Err(err),
    }
}

/// Accounts and the sum of balances per ledger.
#[derive(Clone, Debug, Deserialize)]
pub struct Totals {
    pub ledger: String,
    pub accounts: i64,
    pub total: i64,
}

pub async fn totals(conn: &mut Conn) -> Result<Vec<Totals>, DbError> {
    conn.query(
        "SELECT jsonb_build_object('ledger', a.ledger, 'accounts', count(*), 'total', sum(a.balance)::bigint) \
           FROM ledger.accounts a GROUP BY a.ledger",
        Vec::new(),
    )
    .await
}

/// `LedgerBalance` of the contract.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Balance {
    pub user_id: Uuid,
    pub email: Option<String>,
    pub ledger: String,
    pub balance: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Balances of a ledger, largest first; `after`: the last row of the page
/// before. One user's row with `user_id`.
pub async fn balances(
    conn: &mut Conn,
    ledger: &str,
    user_id: Option<Uuid>,
    after: Option<(i64, Uuid)>,
    limit: i64,
) -> Result<Vec<Balance>, DbError> {
    conn.query(
        "SELECT jsonb_build_object('user_id', a.user_id, 'email', u.email, 'ledger', a.ledger, \
                                   'balance', a.balance, 'updated_at', a.updated_at) \
           FROM ledger.accounts a LEFT JOIN auth.users u ON u.id = a.user_id \
          WHERE a.ledger = $1 AND ($2::uuid IS NULL OR a.user_id = $2::uuid) \
            AND ($3::bigint IS NULL OR (a.balance, a.user_id) < ($3::bigint, $4::uuid)) \
          ORDER BY a.balance DESC, a.user_id DESC LIMIT $5::bigint",
        params![ledger, user_id, after.map(|a| a.0), after.map(|a| a.1), limit],
    )
    .await
}

/// One user's balance in every ledger that has an entry for them.
#[derive(Clone, Debug, Deserialize)]
pub struct UserBalance {
    pub ledger: String,
    pub balance: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// `named_in`: the project whose account `user_id` is (the server API);
/// `None`: the person's id (the console).
pub async fn user_balances(
    conn: &mut Conn,
    user_id: Uuid,
    named_in: Option<Uuid>,
) -> Result<Vec<UserBalance>, DbError> {
    let sql = format!(
        "SELECT jsonb_build_object('ledger', a.ledger, 'balance', a.balance, 'updated_at', a.updated_at) \
           FROM ledger.accounts a WHERE a.user_id = {} ORDER BY a.ledger",
        users::person_named("$2::uuid", "$1::uuid")
    );
    conn.query(&sql, params![user_id, named_in]).await
}

/// Entries of a ledger, newest first, `limit` at most.
pub async fn entries(
    conn: &mut Conn,
    ledger: &str,
    user_id: Option<Uuid>,
    project_id: Option<Uuid>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<EntryRow>, DbError> {
    conn.query(
        "SELECT to_jsonb(e) - 'request_hash' || jsonb_build_object('email', u.email) \
           FROM ledger.entries e LEFT JOIN auth.users u ON u.id = e.user_id \
          WHERE e.ledger = $1 AND ($2::uuid IS NULL OR e.user_id = $2::uuid) \
            AND ($3::uuid IS NULL OR e.project_id = $3::uuid) AND ($4::uuid IS NULL OR e.id < $4::uuid) \
          ORDER BY e.id DESC LIMIT $5::bigint",
        params![ledger, user_id, project_id, before, limit],
    )
    .await
}

/// Entries of a ledger for the server API of `project`: of its accounts
/// only, each under the account's id (`user_id`, optional, is one), newest
/// first. An entry the project did not make itself shows no reason,
/// reference, payment, project or actor (billing.md "A project names its own
/// accounts, and sees no others").
pub async fn entries_of_project(
    conn: &mut Conn,
    ledger: &str,
    project_id: Uuid,
    user_id: Option<Uuid>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<EntryRow>, DbError> {
    let sql = format!(
        "SELECT jsonb_build_object('id', e.id, 'ledger', e.ledger, 'user_id', {ACCOUNT_ID}, \
                'direction', e.direction, 'amount', e.amount, 'balance_after', e.balance_after, \
                'created_at', e.created_at) \
             || CASE WHEN e.project_id = c.project_id \
                     THEN jsonb_build_object('reason', e.reason, 'reference', e.reference, \
                                             'payment_id', e.payment_id, 'project_id', e.project_id, 'actor', e.actor) \
                     ELSE '{{}}'::jsonb END \
           FROM ledger.entries e JOIN auth.consents c ON c.user_id = e.user_id AND c.project_id = $2::uuid \
          WHERE e.ledger = $1 AND ($3::uuid IS NULL OR {ACCOUNT_ID} = $3::uuid) AND {IN_VIEW} \
            AND ($4::uuid IS NULL OR e.id < $4::uuid) \
          ORDER BY e.id DESC LIMIT $5::bigint"
    );
    conn.query(&sql, params![ledger, project_id, user_id, before, limit]).await
}

/// The nightly check (billing.md "Integrity check"): per ledger, the sum of
/// the entries equals the sum of the balances. Ledgers that differ.
pub async fn integrity_failures(conn: &mut Conn) -> Result<Vec<String>, DbError> {
    #[derive(Deserialize)]
    struct Row {
        ledger: String,
    }
    let rows: Vec<Row> = conn
        .query(
            "SELECT jsonb_build_object('ledger', d.name) FROM ledger.definitions d \
              WHERE COALESCE((SELECT sum(a.balance) FROM ledger.accounts a WHERE a.ledger = d.name), 0) \
                 <> COALESCE((SELECT sum(CASE WHEN e.direction = 'credit' THEN e.amount ELSE -e.amount END) \
                                FROM ledger.entries e WHERE e.ledger = d.name), 0)",
            Vec::new(),
        )
        .await?;
    Ok(rows.into_iter().map(|r| r.ledger).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_namespaced_by_who_asks() {
        let project = Uuid::from_u128(7);
        let payment = Uuid::from_u128(9);
        assert_eq!(Origin::Project(project).key("job-0001"), "p:00000000000000000000000000000007:job-0001");
        assert_eq!(Origin::Admin("Ana".into()).key("job-0001"), "adm:job-0001");
        // A project naming a payment's id as its key lands in its own namespace.
        assert_ne!(Origin::Project(project).key(&payment.simple().to_string()), Origin::Payment(payment).key(""));
        let longest = Origin::Project(project).key(&"k".repeat(KEY_MAX));
        assert!(longest.len() <= 160, "fits the column: {}", longest.len());
    }

    #[test]
    fn the_request_hash_covers_what_the_caller_chose() {
        let origin = Origin::Project(Uuid::from_u128(1));
        let base = Post {
            ledger: "credits",
            user_id: Uuid::from_u128(2),
            direction: Direction::Debit,
            amount: 5,
            floor: Some(0),
            origin: &origin,
            idempotency_key: "job-0001",
            reason: "summary",
            reference: None,
            payment_id: None,
            emit: false,
            named_in: None,
        };
        let same = request_hash(&base);
        assert_eq!(same, request_hash(&base.clone()));
        assert_eq!(same.len(), 64);
        for other in [
            Post { amount: 6, ..base.clone() },
            Post { direction: Direction::Credit, ..base.clone() },
            Post { user_id: Uuid::from_u128(3), ..base.clone() },
            Post { ledger: "points", ..base.clone() },
            Post { reason: "other", ..base.clone() },
            Post { reference: Some("r"), ..base.clone() },
        ] {
            assert_ne!(same, request_hash(&other));
        }
        // The floor is the ledger's setting, not the caller's choice.
        assert_eq!(same, request_hash(&Post { floor: None, ..base }));
    }
}
