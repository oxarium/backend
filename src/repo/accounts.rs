use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::models::Account;

#[derive(Debug, FromRow)]
pub struct AccountRow {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub password_hash: String,
    pub mfa_enabled: bool,
    pub totp_key_id: Option<String>,
    pub totp_secret: Option<Vec<u8>>,
    pub totp_pending_key_id: Option<String>,
    pub totp_pending_secret: Option<Vec<u8>>,
    pub created_at: OffsetDateTime,
    /// Instance operator.
    pub operator: bool,
    /// Owner or admin of at least one workspace.
    pub privileged: bool,
}

/// Columns of [`AccountRow`] (the two flags are computed).
macro_rules! columns {
    () => {
        "id, email, name, password_hash, mfa_enabled, totp_key_id, totp_secret, \
         totp_pending_key_id, totp_pending_secret, created_at, \
         EXISTS (SELECT 1 FROM operators o WHERE o.account_id = accounts.id) AS operator, \
         EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = accounts.id AND m.role IN ('owner', 'admin')) \
             AS privileged"
    };
}

/// WS-04: owners, admins and operators must turn on TOTP before changing anything.
pub fn mfa_required(require_mfa: bool, mfa_enabled: bool, operator: bool, privileged: bool) -> bool {
    require_mfa && !mfa_enabled && (operator || privileged)
}

impl AccountRow {
    /// README "Recent sign-in": the second factor when it is on (the password alone is refused),
    /// else the password, else a new sign-in.
    pub fn confirm_with(&self) -> &'static str {
        if self.mfa_enabled {
            "totp"
        } else if self.password_hash != crate::password::NO_PASSWORD {
            "password"
        } else {
            "sign_in"
        }
    }

    pub fn to_model(&self, require_mfa: bool) -> Account {
        Account {
            id: self.id,
            email: self.email.clone(),
            name: self.name.clone(),
            mfa_enabled: self.mfa_enabled,
            mfa_required: mfa_required(require_mfa, self.mfa_enabled, self.operator, self.privileged),
            operator: self.operator,
            confirm_with: self.confirm_with(),
            created_at: self.created_at,
        }
    }
}

pub async fn find_by_email(db: impl PgExecutor<'_>, email: &str) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM accounts WHERE email = $1"))
        .bind(email)
        .fetch_optional(db)
        .await
}

pub async fn find_by_id(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM accounts WHERE id = $1")).bind(id).fetch_optional(db).await
}

pub async fn email_exists(db: impl PgExecutor<'_>, email: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE email = $1)").bind(email).fetch_one(db).await
}

/// Inserts an account; a duplicate email surfaces as a unique violation on
/// `accounts_email_key`.
pub async fn insert(
    db: impl PgExecutor<'_>,
    email: &str,
    name: &str,
    password_hash: &str,
) -> Result<AccountRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO accounts (id, email, name, password_hash) VALUES ($1, $2, $3, $4) RETURNING ",
        columns!()
    ))
    .bind(Uuid::now_v7())
    .bind(email)
    .bind(name)
    .bind(password_hash)
    .fetch_one(db)
    .await
}

pub async fn update_name(db: impl PgExecutor<'_>, id: Uuid, name: &str) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!("UPDATE accounts SET name = $2, updated_at = now() WHERE id = $1 RETURNING ", columns!()))
        .bind(id)
        .bind(name)
        .fetch_optional(db)
        .await
}

pub async fn update_password_hash(db: impl PgExecutor<'_>, id: Uuid, hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE accounts SET password_hash = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(hash)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_pending_totp(db: impl PgExecutor<'_>, id: Uuid, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE accounts SET totp_pending_key_id = $2, totp_pending_secret = $3, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// Activates the pending secret (same AAD, so the ciphertext moves as is) and
/// records the step used to confirm it. `false` if the state changed meanwhile.
pub async fn activate_totp(db: impl PgExecutor<'_>, id: Uuid, step: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE accounts SET totp_key_id = totp_pending_key_id, totp_secret = totp_pending_secret, \
                totp_pending_key_id = NULL, totp_pending_secret = NULL, mfa_enabled = true, \
                totp_last_step = $2, updated_at = now() \
         WHERE id = $1 AND NOT mfa_enabled AND totp_pending_secret IS NOT NULL",
    )
    .bind(id)
    .bind(step)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn disable_totp(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE accounts SET mfa_enabled = false, totp_key_id = NULL, totp_secret = NULL, \
                totp_pending_key_id = NULL, totp_pending_secret = NULL, totp_last_step = NULL, updated_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Atomically records `step` as used; `false` means the step (or a later one)
/// was already accepted: a replayed code.
pub async fn claim_totp_step(db: impl PgExecutor<'_>, id: Uuid, step: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE accounts SET totp_last_step = $2 \
         WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
    )
    .bind(id)
    .bind(step)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}
