//! The admin calls that change accounts (auth.md "Phase A admin calls
//! (A5)"): what their bodies may hold, and `createUser`. What each one
//! changes is decided by the functions that the sign-up, the console and the
//! importer use too (docs/auth-parity.md section 4).

use argon2::password_hash::phc::PasswordHash;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, PoisonError};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::super::signup::{Refused, refused_answer};
use super::super::{
    Error, LinkFlow, answer, body, env_of, project_sign_out_sql, query, redirect_of, sign_out_held_sql,
};
use super::AdminKey;
use super::audit;
use super::{Account, USER_BY_ID, project_of};
use crate::crypto::{random_array, sha256};
use crate::db::pgwire::{Statement, StatementResult};
use crate::enduser::ended::Ended;
use crate::enduser::flow::{new_token, token_hash};
use crate::enduser::mail::Purpose;
use crate::enduser::signin::{CodeError, CodeRequest};
use crate::enduser::store::{self, KeyAccount, NewAccount, USER_HELD};
use crate::enduser::users::{ACCOUNT_ID, consented, events_sql};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{connect, member, notices, signin, token};
use crate::error::AppError;
use crate::params;
use crate::password;
use crate::state::AppState;
use crate::wsdb::{first, statement};

/// `app_metadata` past this is refused (docs/auth-parity.md section 4).
const APP_METADATA_MAX_BYTES: usize = 1024;
/// The longest `ban_duration`: 100 years.
const BAN_MAX: Duration = Duration::days(36_525);
/// Argon2id of an imported `password_hash`: the most memory (KiB), passes
/// and lanes. Checked before anything is hashed or stored: a hash that asks
/// for 4 GiB would take the server down at that user's sign-in.
const ARGON2_M_MAX: u32 = 65_536;
const ARGON2_T_MAX: u32 = 10;
const ARGON2_P_MAX: u32 = 4;
/// Argon2id's memory times passes (KiB): the work of one verification,
/// at most that of m=64 MiB, t=4.
const ARGON2_MT_MAX: u32 = 262_144;

/// The body of `createUser` and `updateUserById`, GoTrue's
/// `AdminUserParams`. Unknown fields are ignored, as there.
#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct UserBody {
    pub id: Option<String>,
    pub aud: Option<String>,
    pub role: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub password: Option<String>,
    pub password_hash: Option<String>,
    /// `null` is "not given", as at GoTrue (Go's JSON), for every field.
    pub email_confirm: Option<bool>,
    pub phone_confirm: Option<bool>,
    pub user_metadata: Option<Value>,
    pub app_metadata: Option<Value>,
    pub ban_duration: Option<String>,
}

const fn bad(msg: &'static str) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "validation_failed", msg)
}

const fn unprocessable(code: &'static str, msg: &'static str) -> Error {
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, code, msg)
}

const fn email_exists() -> Error {
    unprocessable("email_exists", "A user with this email address has already been registered")
}

/// What both calls refuse before anything is read: `role` and `aud` other
/// than `authenticated` (ignoring them would let an app believe that it had
/// made an admin), a phone (phase C), and a password next to a hash.
fn refused_fields(b: &UserBody) -> Result<(), Error> {
    for value in [&b.role, &b.aud].into_iter().flatten() {
        if value != "authenticated" {
            return Err(bad("Only role and aud 'authenticated' exist: put roles of your app into app_metadata"));
        }
    }
    if b.phone.as_deref().is_some_and(|p| !p.is_empty()) || b.phone_confirm == Some(true) {
        return Err(unprocessable("phone_provider_disabled", "Phone logins are disabled"));
    }
    if b.password.is_some() && b.password_hash.is_some() {
        return Err(bad("Only a password or a password hash should be provided"));
    }
    Ok(())
}

/// A metadata object of the body, merged at the top level into `{}`: `null`
/// removes a key, so it is not kept. `None`: not an object.
fn top_level(value: Option<&Value>, ours: &[&str]) -> Option<Map<String, Value>> {
    match value {
        None | Some(Value::Null) => Some(Map::new()),
        Some(Value::Object(map)) => Some(
            map.iter()
                .filter(|(k, v)| !v.is_null() && !ours.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        Some(_) => None,
    }
}

/// `user_metadata` and `app_metadata` of a new account; `provider` and
/// `providers` of `app_metadata` are ours, writes to them are ignored.
fn metadata(b: &UserBody) -> Result<(Value, Value), Error> {
    let user = top_level(b.user_metadata.as_ref(), &[]).ok_or(bad("user_metadata must be an object"))?;
    let app =
        top_level(b.app_metadata.as_ref(), &["provider", "providers"]).ok_or(bad("app_metadata must be an object"))?;
    let (user, app) = (Value::Object(user), Value::Object(app));
    if !token::user_metadata_fits(&user) {
        return Err(unprocessable("validation_failed", "user_metadata is larger than 16 KiB"));
    }
    if app.to_string().len() > APP_METADATA_MAX_BYTES {
        return Err(unprocessable("validation_failed", "app_metadata is larger than 1 KiB"));
    }
    Ok((user, app))
}

/// A duration in Go's format (`24h`, `1h30m`, `1.5h`, `300ms`), as GoTrue's
/// `ban_duration`, counted in whole nanoseconds. `None`: not that format,
/// or longer than [`BAN_MAX`].
fn go_duration(text: &str) -> Option<Duration> {
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let max = i128::from(BAN_MAX.whole_seconds()) * 1_000_000_000;
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let number_end = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
        let (number, tail) = rest.split_at(number_end);
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') || whole.len() + fraction.len() > 24 {
            return None;
        }
        let unit_end = tail.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(unit_end);
        let unit: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let whole: i128 = if whole.is_empty() { 0 } else { whole.parse().ok()? };
        let scale = 10i128.checked_pow(u32::try_from(fraction.len()).ok()?)?;
        let fraction: i128 = if fraction.is_empty() { 0 } else { fraction.parse().ok()? };
        total = total.checked_add(whole.checked_mul(unit)?)?.checked_add(fraction.checked_mul(unit)? / scale)?;
        if total > max {
            return None;
        }
        rest = tail;
    }
    let d = Duration::nanoseconds(i64::try_from(total).ok()?);
    Some(if negative { -d } else { d })
}

/// `ban_duration`: `Some(None)` lifts the ban (`none`, or a duration that
/// ends at once), `Some(Some(until))` sets it, `None` leaves it.
fn ban_of(b: &UserBody) -> Result<Option<Option<OffsetDateTime>>, Error> {
    let Some(text) = b.ban_duration.as_deref() else { return Ok(None) };
    if text == "none" {
        return Ok(Some(None));
    }
    let d = go_duration(text).ok_or(bad("invalid format for ban duration, use Go's (24h, 1h30m) up to 100 years"))?;
    Ok(Some((d > Duration::ZERO).then(|| OffsetDateTime::now_utc() + d)))
}

/// An imported `password_hash`: bcrypt of cost 4–14, or Argon2id within
/// [`ARGON2_M_MAX`], [`ARGON2_T_MAX`], [`ARGON2_P_MAX`] and
/// [`ARGON2_MT_MAX`]. Its cost is read here, before it is stored.
fn imported_hash(hash: &str) -> Result<(), Error> {
    if password::is_bcrypt(hash) {
        return Ok(());
    }
    let refused = || {
        bad("password_hash must be bcrypt (cost 4 to 14) or Argon2id (m up to 65536, t up to 10, p up to 4, m*t up to \
             262144)")
    };
    let parsed = PasswordHash::new(hash).map_err(|_| refused())?;
    let get = |name: &str| parsed.params.get_decimal(name);
    let fits = parsed.algorithm.as_str() == "argon2id"
        && parsed.version == Some(19)
        && parsed.salt.is_some()
        && parsed.hash.as_ref().is_some_and(|h| (16..=64).contains(&h.len()))
        && get("m").is_some_and(|m| (8..=ARGON2_M_MAX).contains(&m))
        && get("t").is_some_and(|t| (1..=ARGON2_T_MAX).contains(&t))
        && get("p").is_some_and(|p| (1..=ARGON2_P_MAX).contains(&p))
        && get("m").zip(get("t")).is_some_and(|(m, t)| m.saturating_mul(t) <= ARGON2_MT_MAX);
    if fits { Ok(()) } else { Err(refused()) }
}

/// `POST /admin/users`: `createUser`. One transaction, announced with
/// `user.created`; no mail.
pub(super) async fn create_user(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    raw_body: Bytes,
) -> Response {
    match create(&state, &ctx, &key, &raw_body).await {
        Ok(account) => answer(StatusCode::OK, &account.user()),
        Err(refused) => refused_answer(refused),
    }
}

async fn create(state: &AppState, ctx: &Ctx, key: &AdminKey, raw_body: &[u8]) -> Result<Account, Refused> {
    let project = project_of(ctx)?;
    let b: UserBody = body(raw_body)?;
    refused_fields(&b)?;
    let id = match b.id.as_deref() {
        None => None,
        Some(text) => match Uuid::try_parse(text) {
            Ok(id) if !id.is_nil() => Some(id),
            _ => return Err(unprocessable("validation_failed", "id must be a UUID that is not nil").into()),
        },
    };
    let email = match b.email.as_deref().filter(|e| !e.is_empty()) {
        None => return Err(bad("Cannot create a user without either an email or phone").into()),
        Some(raw) => web::email(raw).ok_or(bad("Unable to validate email address: invalid format"))?,
    };
    let (user_metadata, app_metadata) = metadata(&b)?;
    let banned_until = ban_of(&b)?.flatten();
    let told = audit::payload(key, &audit::fields_of(raw_body), &[]);
    if let Some(hash) = b.password_hash.as_deref() {
        imported_hash(hash)?;
    }
    let hash = match b.password.as_deref() {
        None | Some("") => b.password_hash,
        Some(password) => {
            let api = ctx.api.as_ref().ok_or_else(super::invalid_api_key)?;
            let client =
                web::client_of(state, ctx, &api.project.project_ref).await?.ok_or_else(super::invalid_api_key)?;
            let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
            let reasons = signin::weak_reasons(password, &email, min);
            if !reasons.is_empty() {
                return Err(Refused::Weak(reasons, min));
            }
            Some(state.passwords.hash_behind(password.to_owned(), project).await?)
        }
    };
    let account = NewAccount {
        project,
        email: Some(&email),
        metadata: &user_metadata,
        password_hash: hash.as_deref(),
        scopes: super::super::SCOPE,
        preview: false,
        outside: None,
        key: Some(KeyAccount {
            id,
            confirm: b.email_confirm == Some(true),
            app_metadata: &app_metadata,
            banned_until,
            audit: Some(("auth.user_created", &told)),
            by: "key",
        }),
    };
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let Some(made) = store::create_account(&mut conn, &ctx.macs, &account).await? else {
        #[derive(Deserialize)]
        struct Taken {
            email: bool,
        }
        let taken: Taken = conn
            .query_one(
                "SELECT jsonb_build_object('email', EXISTS (SELECT 1 FROM auth.consents \
                                                             WHERE project_id = $1 AND email = $2))",
                params![project, email.as_str()],
            )
            .await?;
        return Err(if taken.email { email_exists() } else { unprocessable("validation_failed", "id is taken") }.into());
    };
    crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
    Ok(conn.row(&USER_BY_ID, params![project, made.id]).await?.ok_or_else(Error::unavailable)?)
}

/// The codes and links of this project's API that wait for an address
/// (`$3`, the client `$4`).
const END_CODES: &str = "UPDATE auth_private.codes SET consumed_at = now() \
     WHERE email = $3::text AND consumed_at IS NULL AND flow LIKE 'gotrue|%' \
       AND (CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb ->> 'c' END) = $4::text \
       AND $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL";
/// What waits for the account `$2` of `$1`: a sign-up, an address change,
/// a re-authentication.
const END_WAITING: &str = "DELETE FROM auth_private.challenges \
     WHERE project_id = $1 AND user_id = $2 AND consumed_at IS NULL \
       AND kind IN ('signup', 'email_change_current', 'email_change_new', 'reauthentication')";

/// The addresses told today that a key changed their account: at most one
/// mail a day and address. Keyed by a hash, so no address is kept here.
static TOLD: LazyLock<Mutex<(i64, HashSet<[u8; 32]>)>> = LazyLock::new(Mutex::default);
/// Past this many addresses in a day nobody more is remembered, and each is
/// told (the mail limits still hold): an importer's script stays cheap.
const TOLD_MAX: usize = 20_000;

fn first_today(address: &str) -> bool {
    let day = OffsetDateTime::now_utc().unix_timestamp() / 86_400;
    let key = sha256(address.as_bytes());
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    if told.0 != day {
        *told = (day, HashSet::new());
    }
    if told.1.len() >= TOLD_MAX {
        return !told.1.contains(&key);
    }
    told.1.insert(key)
}

/// A metadata object of `updateUserById` merged into `read` at the top
/// level: `null` removes a key, `ours` are ignored. `None`: not an object.
fn merged(read: &Value, patch: Option<&Value>, ours: &[&str]) -> Option<Value> {
    let mut out = read.as_object().cloned().unwrap_or_default();
    match patch {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (k, v) in map.iter().filter(|(k, _)| !ours.contains(&k.as_str())) {
                if v.is_null() {
                    out.remove(k);
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        Some(_) => return None,
    }
    Some(Value::Object(out))
}

/// A metadata object of `updateUserById` as its merge in SQL takes it: the
/// keys it sets (without `null` and `ours`), and those `null` removes, as a
/// Postgres array literal. Checked to be an object by [`merged`] before.
fn patch(value: Option<&Value>, ours: &[&str]) -> (String, String) {
    let Some(Value::Object(map)) = value else { return ("{}".to_owned(), "{}".to_owned()) };
    let kept = map.iter().filter(|(k, _)| !ours.contains(&k.as_str()));
    let set: Map<String, Value> =
        kept.clone().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let gone: Vec<String> = kept
        .filter(|(_, v)| v.is_null())
        .map(|(k, _)| format!("\"{}\"", k.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    (Value::Object(set).to_string(), format!("{{{}}}", gone.join(",")))
}

/// The account `updateUserById` changes, read first.
#[derive(Deserialize)]
struct Current {
    holder: Uuid,
    email: Option<String>,
    /// The holder is a person (it has an address of its own).
    person: bool,
    user_metadata: Box<RawValue>,
    app_metadata: Box<RawValue>,
    /// The new address has an account here already.
    taken: bool,
}

/// Refuses what `b` would make of the account's metadata when it is too
/// long. The merge itself is the `UPDATE`'s; the values made here, many
/// times as long as their text, end here too.
fn metadata_fits(current: &Current, b: &UserBody) -> Result<(), Refused> {
    let stored = |text: &RawValue| serde_json::from_str::<Value>(text.get()).map_err(AppError::internal);
    let user = merged(&stored(&current.user_metadata)?, b.user_metadata.as_ref(), &[])
        .ok_or(bad("user_metadata must be an object"))?;
    let app = merged(&stored(&current.app_metadata)?, b.app_metadata.as_ref(), &["provider", "providers"])
        .ok_or(bad("app_metadata must be an object"))?;
    if !token::user_metadata_fits(&user) {
        return Err(unprocessable("validation_failed", "user_metadata is larger than 16 KiB").into());
    }
    if app.to_string().len() > APP_METADATA_MAX_BYTES {
        return Err(unprocessable("validation_failed", "app_metadata is larger than 1 KiB").into());
    }
    Ok(())
}

/// `PUT /admin/users/{id}`: `updateUserById`. Everything is checked
/// before anything is written; the writes are one transaction, the user
/// is read in it.
pub(super) async fn update_user(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path(id): Path<String>,
    raw_body: Bytes,
) -> Response {
    match update(&state, &ctx, &key, &id, &raw_body).await {
        Ok(account) => answer(StatusCode::OK, &account.user()),
        Err(refused) => refused_answer(refused),
    }
}

async fn update(state: &AppState, ctx: &Ctx, key: &AdminKey, id: &str, raw_body: &[u8]) -> Result<Account, Refused> {
    let project = project_of(ctx)?;
    let id = Uuid::try_parse(id)
        .map_err(|_| Error::new(StatusCode::NOT_FOUND, "validation_failed", "user_id must be an UUID"))?;
    let b: UserBody = body(raw_body)?;
    refused_fields(&b)?;
    if b.password_hash.is_some() {
        return Err(bad("password_hash is taken by createUser only").into());
    }
    let new_email = match b.email.as_deref().filter(|e| !e.is_empty()) {
        None => None,
        Some(raw) => Some(web::email(raw).ok_or(bad("Unable to validate email address: invalid format"))?),
    };
    let ban = ban_of(&b)?;
    let password = b.password.as_deref().filter(|p| !p.is_empty());
    let confirm = b.email_confirm == Some(true);
    let api = ctx.api.as_ref().ok_or_else(super::invalid_api_key)?;
    let client = web::client_of(state, ctx, &api.project.project_ref).await?.ok_or_else(super::invalid_api_key)?;
    let not_found = || Error::new(StatusCode::NOT_FOUND, "user_not_found", "User not found");
    // A ban closes the account for the Data API before and after it.
    let banning = matches!(ban, Some(Some(_)));
    if banning {
        crate::enduser::ended::account_closed(state, project, id).await;
    }

    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let read = format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'email', c.email, 'person', u.email IS NOT NULL, \
                                   'user_metadata', c.user_metadata, 'app_metadata', c.app_metadata, \
                                   'taken', EXISTS (SELECT 1 FROM auth.consents o \
                                                     WHERE o.project_id = $1 AND o.email = $3::text \
                                                       AND o.user_id <> c.user_id)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {consented} AND c.deleted_at IS NULL",
        consented = consented("c"),
    );
    let current: Current =
        conn.query_opt(&read, params![project, id, new_email.as_deref()]).await?.ok_or_else(not_found)?;
    let new_email = new_email.filter(|new| current.email.as_deref() != Some(new.as_str()));
    if new_email.is_some() && current.taken {
        return Err(email_exists().into());
    }
    metadata_fits(&current, &b)?;
    let address = new_email.as_deref().or(current.email.as_deref()).unwrap_or("");
    let hash = match password {
        None => None,
        Some(password) => {
            let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
            let reasons = signin::weak_reasons(password, address, min);
            if !reasons.is_empty() {
                return Err(Refused::Weak(reasons, min));
            }
            // No connection is held while the hash waits for its slot: a
            // script's parallel calls would take every one of the workspace.
            drop(conn);
            let hash = state.passwords.hash_behind(password.to_owned(), project).await?;
            conn = connect(state, ctx.tenant.workspace_id).await?;
            Some(hash)
        }
    };
    let client_id = client.id();
    let take = "UPDATE auth.consents SET email = $3, is_anonymous = false, updated_at = now(), \
                       confirmed_by = CASE WHEN $4::boolean THEN 'key' END, \
                       email_confirmed_at = CASE WHEN $4::boolean THEN coalesce(email_confirmed_at, now()) \
                                                 ELSE email_confirmed_at END \
                 WHERE project_id = $1 AND user_id = $2";
    // `email_confirm` alone: the project vouches; a sign-up that waits
    // starts its password and metadata, unless two sign-ups contest it.
    let start_signup = "WITH ch AS (UPDATE auth_private.challenges SET consumed_at = now() \
                                     WHERE kind = 'signup' AND project_id = $1 AND user_id = $2 \
                                       AND consumed_at IS NULL \
                                    RETURNING password_hash, contested, data, created_at, expires_at), \
                             newest AS (SELECT * FROM ch WHERE expires_at > now() AND NOT contested \
                                         ORDER BY created_at DESC LIMIT 1), \
                             meta AS (UPDATE auth.consents c \
                                         SET user_metadata = c.user_metadata \
                                                             || coalesce(n.data -> 'user_metadata', '{}'::jsonb) \
                                        FROM newest n WHERE c.project_id = $1 AND c.user_id = $2 RETURNING 1) \
         INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
         SELECT $1, $2, n.password_hash FROM newest n WHERE n.password_hash IS NOT NULL \
         ON CONFLICT (project_id, user_id) DO NOTHING";
    let vouch = "UPDATE auth.consents SET email_confirmed_at = coalesce(email_confirmed_at, now()), \
                        confirmed_by = 'key', updated_at = now() \
                  WHERE project_id = $1 AND user_id = $2";
    // Only for an account of this holder: `user_id` points at the holder,
    // which may have lost the account while the hash waited.
    let set_password = "INSERT INTO auth_private.project_passwords (project_id, user_id, hash, set_by) \
                        SELECT $1, $2, $3, 'key' \
                         WHERE EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $1 AND user_id = $2) \
                        ON CONFLICT (project_id, user_id) DO UPDATE SET hash = EXCLUDED.hash, set_by = 'key', \
                                                                        updated_at = now()";
    // Merged in the UPDATE itself, as GoTrue merges in the transaction it
    // read the row in: two updates at once both keep their keys.
    let metadata = "UPDATE auth.consents \
                       SET user_metadata = (user_metadata || $3::jsonb) - $4::text[], \
                           app_metadata = (app_metadata || $5::jsonb) - $6::text[], updated_at = now() \
                     WHERE project_id = $1 AND user_id = $2 \
                       AND (user_metadata IS DISTINCT FROM (user_metadata || $3::jsonb) - $4::text[] \
                            OR app_metadata IS DISTINCT FROM (app_metadata || $5::jsonb) - $6::text[])";
    let set_ban = "UPDATE auth.consents SET banned_until = $3::timestamptz, updated_at = now() \
                    WHERE project_id = $1 AND user_id = $2";
    let (held, sign_out) = (sign_out_held_sql(), project_sign_out_sql());
    let event = events_sql("user.updated", "c.project_id = $1 AND c.user_id = $2 AND c.updated_at = now()", false);
    let answer = format!(
        "SELECT {account} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND c.user_id = $2 AND {consented}",
        account = Account::select(),
        consented = consented("c"),
    );
    let nil = Uuid::nil();
    let told = audit::payload(key, &audit::fields_of(raw_body), &[]);
    // The writes go by the holder read before. When the account got another
    // holder meanwhile they match nothing and the answer is empty: the
    // account is read again and the writes go once more.
    let mut current = current;
    let mut again = true;
    let (account, old, ended) = loop {
        // A new address: the account leaves its person first (rule 1), in
        // the transaction of the change: an error after it writes nothing,
        // and the account keeps its person.
        let (holder, open) = match &new_email {
            Some(_) if current.person => match member::leave_open(&mut conn, project, current.holder).await? {
                member::Left::Holder(holder) => (holder, true),
                member::Left::Kept => (current.holder, true),
                member::Left::NoAccount => (current.holder, false),
            },
            _ => (current.holder, false),
        };
        let old = current.email.clone();
        let address = new_email.as_deref().or(old.as_deref()).unwrap_or("");
        let mut statements: Vec<Statement<'_>> = Vec::new();
        let mut sign_out_at = None;
        if hash.is_some() {
            statements.push(statement(USER_HELD, params![holder]));
        }
        if let Some(new) = &new_email {
            statements.push(statement(END_CODES, params![project, holder, old.as_deref(), client_id]));
            statements.push(statement(END_WAITING, params![project, holder]));
            statements.push(statement(take, params![project, holder, new.as_str(), confirm]));
        } else if confirm {
            statements.push(statement(start_signup, params![project, holder]));
            statements.push(statement(vouch, params![project, holder]));
        }
        if let Some(hash) = &hash {
            statements.push(statement(set_password, params![project, holder, hash.as_str()]));
            statements.push(statement(&held, params![id, project, None::<&str>]));
            sign_out_at = Some(statements.len());
            statements.push(statement(&sign_out, params![id, project, nil, "global", None::<&str>]));
            statements.push(statement(END_WAITING, params![project, holder]));
            statements.push(statement(END_CODES, params![project, holder, address, client_id]));
        }
        if b.user_metadata.is_some() || b.app_metadata.is_some() {
            let (user, user_gone) = patch(b.user_metadata.as_ref(), &[]);
            let (app, app_gone) = patch(b.app_metadata.as_ref(), &["provider", "providers"]);
            statements.push(statement(metadata, params![project, holder, user, user_gone, app, app_gone]));
        }
        if let Some(until) = ban {
            statements.push(statement(set_ban, params![project, holder, until]));
            if until.is_some() && hash.is_none() {
                statements.push(statement(&held, params![id, project, None::<&str>]));
                sign_out_at = Some(statements.len());
                statements.push(statement(&sign_out, params![id, project, nil, "global", None::<&str>]));
            }
        }
        statements.push(statement(&event, params![project, holder]));
        statements.push(audit::event(project, holder, "auth.user_updated", &told));
        statements.push(statement(&answer, params![project, holder]));
        let mut results = match conn.run(&statements).await {
            Ok(results) => results,
            Err(err) => {
                if open {
                    conn.rollback().await.ok();
                }
                if err.unique_violation().is_some() && new_email.is_some() {
                    return Err(email_exists().into());
                }
                return Err(err.into());
            }
        };
        if let Some(account) = first(results.pop())? {
            if open {
                conn.commit().await?;
            }
            break (account, old, Ended::of(sign_out_at.and_then(|i| results.get(i)))?);
        }
        if open {
            conn.rollback().await?;
        }
        if !std::mem::take(&mut again) {
            return Err(not_found().into());
        }
        current = conn.query_opt(&read, params![project, id, new_email.as_deref()]).await?.ok_or_else(not_found)?;
        if new_email.is_some() && current.taken {
            return Err(email_exists().into());
        }
    };
    drop(conn);
    ended.tell(state, ctx.tenant.workspace_id).await;
    if banning {
        crate::enduser::ended::account_closed(state, project, id).await;
    }
    crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
    let old = old.as_deref();
    // Told at the address the account had: a new address, a new password.
    let app = &client.branding.app_name;
    if let Some(old) = old.filter(|_| new_email.is_some()).filter(|old| first_today(old)) {
        notices::address_changed(state, &ctx.tenant, ctx.lang(None), old, app);
    } else if let Some(to) = old.filter(|_| hash.is_some()).filter(|to| first_today(to)) {
        notices::password_changed(state, &ctx.tenant, ctx.lang(None), to);
    }
    Ok(account)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeleteBody {
    should_soft_delete: Option<bool>,
}

/// The account `deleteUser` ends, read first.
#[derive(Deserialize)]
struct ToEnd {
    holder: Uuid,
    email: Option<String>,
    person: bool,
    deleted: bool,
}

/// `DELETE /admin/users/{id}` `{ should_soft_delete? }`: `deleteUser`
/// (docs/auth-parity.md, table). `200 {}`.
pub(super) async fn delete_user(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path(id): Path<String>,
    raw_body: Bytes,
) -> Response {
    // Closed for the Data API before the deletion and after its commit
    // (`delete` holds no connection once it returns).
    let closed = project_of(&ctx).ok().zip(Uuid::try_parse(&id).ok());
    if let Some((project, sub)) = closed {
        crate::enduser::ended::account_closed(&state, project, sub).await;
    }
    match delete(&state, &ctx, &key, &id, &raw_body).await {
        Ok(()) => {
            if let Some((project, sub)) = closed {
                crate::enduser::ended::account_closed(&state, project, sub).await;
            }
            answer(StatusCode::OK, &serde_json::json!({}))
        }
        Err(err) => err.into_response(),
    }
}

async fn delete(state: &AppState, ctx: &Ctx, key: &AdminKey, id: &str, raw_body: &[u8]) -> Result<(), Error> {
    let project = project_of(ctx)?;
    let id = Uuid::try_parse(id)
        .map_err(|_| Error::new(StatusCode::NOT_FOUND, "validation_failed", "user_id must be an UUID"))?;
    let b: DeleteBody =
        if raw_body.iter().all(u8::is_ascii_whitespace) { DeleteBody::default() } else { body(raw_body)? };
    let not_found = || Error::new(StatusCode::NOT_FOUND, "user_not_found", "User not found");
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let read = format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'email', c.email, 'person', u.email IS NOT NULL, \
                                   'deleted', c.deleted_at IS NOT NULL) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {consented}",
        consented = consented("c"),
    );
    let found: ToEnd = conn.query_opt(&read, params![project, id]).await?.ok_or_else(not_found)?;
    let soft = b.should_soft_delete == Some(true);
    let told = audit::payload(key, &audit::fields_of(raw_body), &[("soft", Value::Bool(soft))]);
    if !soft {
        // For good: the function the console's deletion calls, with what the
        // books keep under a key of its own.
        let event = audit::event_parts(project, found.holder, "auth.user_deleted", &told);
        if member::end_account_told(&mut conn, project, found.holder, Some(event)).await? == member::Ended::NoAccount {
            return Err(not_found());
        }
        crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
        return Ok(());
    }
    if found.deleted {
        return Err(not_found());
    }
    // The id stays, so that rows of the app which point at it stay too. The
    // account leaves its person first (whose other accounts and ways in stay
    // theirs), then loses its address, ways in, sessions, what waits and both
    // metadata objects: nobody can sign in to it, and its address is free.
    // In one transaction with the leave: a delete that fails leaves the
    // account with its person.
    let api = ctx.api.as_ref().ok_or_else(super::invalid_api_key)?;
    let (holder, open) = if found.person {
        match member::leave_open(&mut conn, project, found.holder).await? {
            member::Left::Holder(holder) => (holder, true),
            member::Left::Kept => (found.holder, true),
            member::Left::NoAccount => return Err(not_found()),
        }
    } else {
        (found.holder, false)
    };
    let gone = events_sql("user.deleted", "c.project_id = $1 AND c.user_id = $2", true);
    let mut statements: Vec<Statement<'_>> =
        vec![statement(&gone, params![project, holder]), audit::event(project, holder, "auth.user_deleted", &told)];
    let tables = ["auth.identities", "auth_private.project_passwords", "auth_private.refresh_tokens"];
    let deletes: Vec<String> = tables
        .iter()
        .chain(["auth_private.grants", "auth_private.challenges", "auth_private.sessions"].iter())
        .map(|table| format!("DELETE FROM {table} WHERE project_id = $1 AND user_id = $2"))
        .collect();
    statements.extend(deletes.iter().map(|sql| statement(sql, params![project, holder])));
    let (old, client_id) = (found.email.as_deref(), api.project.project_ref.as_str());
    statements.push(statement(END_CODES, params![project, holder, old, client_id]));
    statements.push(statement(
        "UPDATE auth.consents SET email = NULL, email_confirmed_at = NULL, confirmed_by = NULL, phone = NULL, \
                                  phone_confirmed_at = NULL, user_metadata = '{}'::jsonb, app_metadata = '{}'::jsonb, \
                                  preview_user_metadata = NULL, deleted_at = now(), updated_at = now() \
          WHERE project_id = $1 AND user_id = $2",
        params![project, holder],
    ));
    match conn.run(&statements).await {
        Ok(_) if open => conn.commit().await?,
        Ok(_) => {}
        Err(err) => {
            if open {
                conn.rollback().await.ok();
            }
            return Err(err.into());
        }
    }
    crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
    Ok(())
}

/// Invites a project may send in an hour (auth.md "Phase A admin calls
/// (A5)", limits), besides the address's mail limits.
const INVITES_PER_HOUR: u32 = 500;
/// How long an invite's link lives: seven days.
const INVITE_LINK_MINUTES: i32 = 7 * 24 * 60;
/// Invites of this hour, per project (one entry per project, replaced when
/// the hour changes).
static INVITES: LazyLock<Mutex<HashMap<Uuid, (i64, u32)>>> = LazyLock::new(Mutex::default);

fn invite_allowed(project: Uuid) -> bool {
    let hour = OffsetDateTime::now_utc().unix_timestamp() / 3600;
    let mut invites = INVITES.lock().unwrap_or_else(PoisonError::into_inner);
    let (at, sent) = invites.entry(project).or_insert((hour, 0));
    if *at != hour {
        (*at, *sent) = (hour, 0);
    }
    if *sent >= INVITES_PER_HOUR {
        return false;
    }
    *sent += 1;
    true
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InviteBody {
    email: Option<String>,
    data: Option<Value>,
}

/// The account an invite finds for its address; confirmed also when it
/// belongs to a person whose address is proven (an accepted invite joins).
#[derive(Deserialize)]
struct Invited {
    id: Uuid,
    holder: Uuid,
    confirmed: bool,
}

/// `POST /invite?redirect_to=` `{ email, data? }`: `inviteUserByEmail`.
/// Makes an account without a password, or takes the one that is there and
/// not confirmed (a confirmed one is `422 email_exists`), and mails it a
/// sign-in link that lives seven days, without PKCE: another browser opens
/// it. The mail is proof (rule 2): who accepts it signs in and joins. It
/// starts no password of a sign-up that waits.
pub(super) async fn invite_user(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    RawQuery(raw): RawQuery,
    raw_body: Bytes,
) -> Response {
    match invite(&state, &ctx, &key, raw.as_deref(), &raw_body).await {
        Ok(account) => answer(StatusCode::OK, &account.user()),
        Err(refused) => refused_answer(refused),
    }
}

async fn invite(
    state: &AppState,
    ctx: &Ctx,
    key: &AdminKey,
    raw: Option<&str>,
    raw_body: &[u8],
) -> Result<Account, Refused> {
    let b: InviteBody = body(raw_body)?;
    let email = match b.email.as_deref().filter(|e| !e.is_empty()) {
        None => return Err(bad("Missing email address").into()),
        Some(raw) => web::email(raw).ok_or(bad("Unable to validate email address: invalid format"))?,
    };
    let metadata = Value::Object(top_level(b.data.as_ref(), &[]).ok_or(bad("data must be an object"))?);
    if !token::user_metadata_fits(&metadata) {
        return Err(unprocessable("validation_failed", "data is larger than 16 KiB").into());
    }
    let api = ctx.api.as_ref().ok_or_else(super::invalid_api_key)?;
    let client = web::client_of(state, ctx, &api.project.project_ref).await?.ok_or_else(super::invalid_api_key)?;
    // Checked before anything is made or sent.
    let redirect = redirect_of(ctx, &client, query(raw).get("redirect_to").map(String::as_str))?;
    let told = audit::payload(key, &audit::fields_of(raw_body), &[]);
    let invite = Invite { email: &email, metadata: &metadata, client: &client, redirect };
    let limited =
        || Error::new(StatusCode::TOO_MANY_REQUESTS, "over_email_send_rate_limit", "Email rate limit exceeded");
    match invite_account(state, ctx, Who::Key(&told), &invite, &USER_BY_ID).await {
        Ok(invited) => Ok(first(invited.answer)?.ok_or_else(Error::unavailable)?),
        Err(InviteFailure::Confirmed) => Err(email_exists().into()),
        Err(InviteFailure::Limited) => Err(limited().into()),
        Err(InviteFailure::Mail) => Err(Error::unavailable().into()),
        Err(InviteFailure::App(err)) => Err(Error::from(err).into()),
    }
}

/// Who makes an admin change: the project's key, whose audit event (its
/// payload) goes into the change's transaction, or a person in the
/// console, whose event the control plane writes from their session (a row
/// of the Workspace DB never names a console user).
#[derive(Clone, Copy)]
pub(crate) enum Who<'a> {
    Key(&'a Value),
    Console,
}

impl Who<'_> {
    /// `made_by`, `set_by`: `key` or `admin`.
    pub(crate) fn by(self) -> &'static str {
        match self {
            Who::Key(_) => "key",
            Who::Console => "admin",
        }
    }
}

/// An invitation: the address, the metadata of a new account, the
/// project's client and where its link leads.
pub(crate) struct Invite<'a> {
    pub email: &'a str,
    pub metadata: &'a Value,
    pub client: &'a crate::enduser::clients::Client,
    pub redirect: String,
}

/// What [`invite_account`] did: the account's id, whether it is new, and
/// what the caller's SQL answered ([`first`] reads it).
pub(crate) struct InvitedAccount {
    pub id: Uuid,
    pub new: bool,
    pub answer: Option<StatementResult>,
}

/// Why [`invite_account`] did nothing.
pub(crate) enum InviteFailure {
    /// The project has a confirmed account for the address.
    Confirmed,
    /// The project's invitations of the hour, or the address's mails.
    Limited,
    /// No mail can be sent.
    Mail,
    App(crate::error::AppError),
}

impl From<crate::error::AppError> for InviteFailure {
    fn from(err: crate::error::AppError) -> Self {
        Self::App(err)
    }
}

impl From<crate::wsdb::DbError> for InviteFailure {
    fn from(err: crate::wsdb::DbError) -> Self {
        Self::App(err.into())
    }
}

/// Makes an account without a password, or takes the one that is there and
/// not confirmed, and mails it a sign-in link that lives seven days; the
/// earlier link no longer works. `answer` is the SQL that reads the account
/// afterwards, `$1` the project and `$2` its id, in the run that marks the
/// invitation. The key's `inviteUserByEmail` and the console's invite.
pub(crate) async fn invite_account(
    state: &AppState,
    ctx: &Ctx,
    who: Who<'_>,
    i: &Invite<'_>,
    answer: &str,
) -> Result<InvitedAccount, InviteFailure> {
    let project = project_of(ctx).map_err(|_| crate::error::AppError::not_found())?;
    if !invite_allowed(project) {
        crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "invites");
        return Err(InviteFailure::Limited);
    }
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let find = format!(
        "SELECT jsonb_build_object('id', {ACCOUNT_ID}, 'holder', c.user_id, \
                                   'confirmed', c.email_confirmed_at IS NOT NULL \
                                                OR (u.email = c.email AND u.email_verified)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND c.email = $2 AND {consented} AND c.deleted_at IS NULL",
        consented = consented("c"),
    );
    let found: Option<Invited> = conn.query_opt(&find, params![project, i.email]).await?;
    let (id, new) = match found {
        Some(found) if found.confirmed => return Err(InviteFailure::Confirmed),
        Some(found) => (found.id, false),
        None => {
            let none = serde_json::json!({});
            let audit = match who {
                Who::Key(told) => Some(("auth.user_created", told)),
                Who::Console => None,
            };
            let account = NewAccount {
                project,
                email: Some(i.email),
                metadata: i.metadata,
                password_hash: None,
                scopes: super::super::SCOPE,
                preview: false,
                outside: None,
                key: Some(KeyAccount {
                    id: None,
                    confirm: false,
                    app_metadata: &none,
                    banned_until: None,
                    audit,
                    by: who.by(),
                }),
            };
            let made = store::create_account(&mut conn, &ctx.macs, &account).await?;
            (made.ok_or(InviteFailure::Confirmed)?.id, true)
        }
    };
    drop(conn);
    let flow = LinkFlow {
        c: i.client.id().to_owned(),
        r: i.redirect.clone(),
        e: env_of(ctx).as_str().to_owned(),
        ch: None,
        n: false,
        p: None,
        s: None,
        t: None,
        x: None,
        a: false,
    };
    let request = CodeRequest {
        code_id: Uuid::now_v7(),
        email: i.email,
        purpose: Purpose::Invite,
        flow: &flow.encode(),
        browser_hash: &token_hash(&new_token()?),
        allow_new: false,
        link_minutes: INVITE_LINK_MINUTES,
        project: Some(project),
        lang: ctx.lang(None),
        app: &i.client.branding.app_name,
        link_path: "/auth/v1/verify",
        note: None,
    };
    match signin::mail_code(state, ctx, &request).await {
        Ok(store::CodeWritten::Limited) => return Err(InviteFailure::Limited),
        Ok(_) => {}
        Err(CodeError::Mail) => return Err(InviteFailure::Mail),
        Err(CodeError::App(err)) => return Err(err.into()),
    }
    // Set by our invite only, again at each one; accepting it keeps it.
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let mark = format!(
        "UPDATE auth.consents c SET invited_at = now(), updated_at = now() \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2"
    );
    let mut statements = vec![statement(&mark, params![project, id])];
    if let Who::Key(told) = who {
        statements.push(audit::event_of_account(project, id, "auth.user_invited", told));
    }
    statements.push(statement(answer, params![project, id]));
    let answer = conn.run(&statements).await?.pop();
    crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
    Ok(InvitedAccount { id, new, answer })
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LinkBody {
    #[serde(rename = "type")]
    kind: Option<String>,
    email: Option<String>,
    password: Option<String>,
    new_email: Option<String>,
    data: Option<Value>,
    redirect_to: Option<String>,
}

/// `POST /admin/generate_link`: `generateLink`. Mails nothing: the key's
/// holder gets the secrets and passes them on, so the link and the code
/// are never proof (`LinkFlow::a`). Its code is a challenge of its own: it
/// neither ends nor hides a mailed one, and counts in no mail limit.
pub(super) async fn generate_link(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    raw_body: Bytes,
) -> Response {
    match generate(&state, &ctx, &key, &raw_body).await {
        Ok(answer_of) => answer(StatusCode::OK, &answer_of),
        Err(refused) => refused_answer(refused),
    }
}

async fn generate(state: &AppState, ctx: &Ctx, key: &AdminKey, raw_body: &[u8]) -> Result<Value, Refused> {
    let project = project_of(ctx)?;
    let b: LinkBody = body(raw_body)?;
    let kind = b.kind.as_deref().unwrap_or("");
    // Link lifetimes: magiclink and recovery 1 h, signup 24 h, invite 7 days.
    let minutes = match kind {
        "magiclink" | "recovery" => 60,
        "signup" => 24 * 60,
        "invite" => INVITE_LINK_MINUTES,
        "email_change_current" | "email_change_new" => 24 * 60,
        _ => {
            return Err(bad(
                "type must be signup, invite, magiclink, recovery, email_change_current or email_change_new",
            )
            .into());
        }
    };
    let email = match b.email.as_deref().filter(|e| !e.is_empty()) {
        None => return Err(bad("Missing email address").into()),
        Some(raw) => web::email(raw).ok_or(bad("Unable to validate email address: invalid format"))?,
    };
    let metadata = Value::Object(top_level(b.data.as_ref(), &[]).ok_or(bad("data must be an object"))?);
    if !token::user_metadata_fits(&metadata) {
        return Err(unprocessable("validation_failed", "data is larger than 16 KiB").into());
    }
    let password = b.password.as_deref().filter(|p| !p.is_empty());
    if kind == "signup" && password.is_none() {
        return Err(bad("Password is required for signup links").into());
    }
    let api = ctx.api.as_ref().ok_or_else(super::invalid_api_key)?;
    let client = web::client_of(state, ctx, &api.project.project_ref).await?.ok_or_else(super::invalid_api_key)?;
    let redirect = redirect_of(ctx, &client, b.redirect_to.as_deref())?;
    let not_found = || Error::new(StatusCode::NOT_FOUND, "user_not_found", "User not found");

    let find = format!(
        "SELECT jsonb_build_object('id', {ACCOUNT_ID}, 'holder', c.user_id, \
                                   'confirmed', c.email_confirmed_at IS NOT NULL \
                                                OR (u.email = c.email AND u.email_verified)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND c.email = $2 AND {consented} AND c.deleted_at IS NULL",
        consented = consented("c"),
    );
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let found: Option<Invited> = conn.query_opt(&find, params![project, email.as_str()]).await?;
    let told = audit::payload(key, &audit::fields_of(raw_body), &[("type", Value::String(kind.to_owned()))]);
    // An address change: one link per call, for the side it names; the new
    // address must be free in the project.
    let change = kind.starts_with("email_change_");
    let new_email = match b.new_email.as_deref().filter(|_| change) {
        Some(raw) => Some(web::email(raw).ok_or(bad("Unable to validate email address: invalid format"))?),
        None if change => return Err(bad("new_email is required for email_change links").into()),
        None => None,
    };
    let account = found.as_ref().map(|f| (f.holder, f.confirmed));
    if let Some(new) = &new_email {
        let taken: Option<Value> = conn
            .query_opt(
                "SELECT to_jsonb(1) FROM auth.consents WHERE project_id = $1 AND email = $2 AND deleted_at IS NULL",
                params![project, new.as_str()],
            )
            .await?;
        if account.is_some() && taken.is_some() {
            return Err(email_exists().into());
        }
    }
    let (existing, verification) = match (kind, found) {
        ("signup" | "invite", Some(found)) if found.confirmed => return Err(email_exists().into()),
        ("recovery" | "email_change_current" | "email_change_new", None) => return Err(not_found().into()),
        ("email_change_current" | "email_change_new", Some(found)) => (Some(found.id), "email_change"),
        ("magiclink", None) => (None, "signup"),
        (_, found) => (found.map(|f| f.id), kind),
    };
    let id = match existing {
        Some(id) => id,
        None => {
            // A password is hashed with no connection held.
            let hash = match password.filter(|_| kind == "signup") {
                None => None,
                Some(password) => {
                    let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
                    let reasons = signin::weak_reasons(password, &email, min);
                    if !reasons.is_empty() {
                        return Err(Refused::Weak(reasons, min));
                    }
                    drop(conn);
                    let hash = state.passwords.hash_behind(password.to_owned(), project).await?;
                    conn = connect(state, ctx.tenant.workspace_id).await?;
                    Some(hash)
                }
            };
            let none = serde_json::json!({});
            let account = NewAccount {
                project,
                email: Some(&email),
                metadata: &metadata,
                password_hash: hash.as_deref(),
                scopes: super::super::SCOPE,
                preview: false,
                outside: None,
                key: Some(KeyAccount {
                    id: None,
                    confirm: false,
                    app_metadata: &none,
                    banned_until: None,
                    audit: Some(("auth.user_created", &told)),
                    by: "key",
                }),
            };
            store::create_account(&mut conn, &ctx.macs, &account).await?.ok_or_else(email_exists)?.id
        }
    };
    // The halves of the change (kept when they wait for the same address),
    // and the side this link is for: its address and its half.
    let (to, half) = match (&new_email, account) {
        (Some(new), Some((holder, confirmed))) => {
            // Refused before anything is written: the change that waits stays.
            if kind == "email_change_current" && !confirmed {
                return Err(
                    unprocessable("validation_failed", "The account has no confirmed address to confirm").into()
                );
            }
            let current = confirmed.then_some(email.as_str());
            let (new_half, current_half) =
                store::admin_email_change(&mut conn, project, holder, current, new, kind == "email_change_new").await?;
            match (kind, current_half) {
                ("email_change_new", _) => (new.clone(), Some(new_half)),
                (_, Some(half)) => (email.clone(), Some(half)),
                (_, None) => return Err(Error::unavailable().into()),
            }
        }
        _ => (email.clone(), None),
    };
    let made_for = match kind {
        "recovery" => Some("recovery".to_owned()),
        _ if change => Some("email_change".to_owned()),
        _ => None,
    };
    let flow = LinkFlow {
        c: client.id().to_owned(),
        r: redirect.clone(),
        e: env_of(ctx).as_str().to_owned(),
        ch: None,
        n: false,
        p: ctx.preview(),
        s: None,
        t: made_for,
        x: half,
        a: true,
    };
    let code_id = Uuid::now_v7();
    let code = signin::six_digits()?;
    let secret = random_array::<32>()?;
    let mut link_token = Vec::with_capacity(48);
    link_token.extend_from_slice(code_id.as_bytes());
    link_token.extend_from_slice(&secret);
    let link_token = data_encoding::BASE64URL_NOPAD.encode(&link_token);
    let hex = data_encoding::HEXLOWER;
    let flow_text = flow.encode();
    let new_code = store::NewCode {
        id: code_id,
        email: &to,
        purpose: if kind == "recovery" { "password" } else { "signin" },
        code_hash: &hex.encode(&ctx.macs.code_hash(code_id, &code)),
        link_hash: &hex.encode(&sha256(&secret)),
        browser_hash: &token_hash(&new_token()?),
        flow: &flow_text,
        allow_new: false,
        link_minutes: minutes,
        project: Some(project),
    };
    let invited = "UPDATE auth.consents c SET invited_at = now(), updated_at = now() \
                    WHERE c.project_id = $1 AND coalesce(c.subject, c.user_id) = $2 AND $3::boolean";
    // A signup link of an account that is there keeps its password, as
    // GoTrue; only its metadata takes the call's `data`.
    let merged = "UPDATE auth.consents c SET user_metadata = c.user_metadata || $3::jsonb, updated_at = now() \
                   WHERE c.project_id = $1 AND coalesce(c.subject, c.user_id) = $2 AND $4::boolean";
    let merge = kind == "signup" && existing.is_some() && metadata.as_object().is_some_and(|m| !m.is_empty());
    store::create_generated_code(&mut conn, &new_code).await?;
    let mut results = conn
        .run(&[
            statement(invited, params![project, id, kind == "invite"]),
            statement(merged, params![project, id, metadata, merge]),
            audit::event_of_account(project, id, "auth.link_generated", &told),
            statement(&USER_BY_ID, params![project, id]),
        ])
        .await?;
    crate::enduser::relay::relay_soon(state, ctx.tenant.workspace_id);
    let account: Account = first(results.pop())?.ok_or_else(not_found)?;
    let mut user = account.user().value()?;
    let prefix = ctx.api.as_ref().map_or("", |api| api.prefix.as_str());
    let action_link = format!(
        "{}{prefix}/auth/v1/verify?token={link_token}&type={verification}&redirect_to={}",
        ctx.base(),
        url::form_urlencoded::byte_serialize(redirect.as_bytes()).collect::<String>()
    );
    if let Some(map) = user.as_object_mut() {
        map.insert("action_link".into(), Value::String(action_link));
        map.insert("email_otp".into(), Value::String(code));
        map.insert("hashed_token".into(), Value::String(link_token));
        map.insert("verification_type".into(), Value::String(verification.to_owned()));
        map.insert("redirect_to".into(), Value::String(redirect));
    }
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_durations_read_as_go_reads_them() {
        assert_eq!(go_duration("24h"), Some(Duration::hours(24)));
        assert_eq!(go_duration("1h30m"), Some(Duration::minutes(90)));
        assert_eq!(go_duration("1.5h"), Some(Duration::minutes(90)));
        assert_eq!(go_duration("300ms"), Some(Duration::milliseconds(300)));
        assert_eq!(go_duration("0"), Some(Duration::ZERO));
        assert_eq!(go_duration("-1h"), Some(Duration::hours(-1)));
        assert_eq!(go_duration("876000h"), Some(Duration::hours(876_000)));
        assert_eq!(go_duration(".5s"), Some(Duration::milliseconds(500)));
        for wrong in ["", "h", "1", "1d", "1h30", "1..5h", "876601h", "none", ".h"] {
            assert_eq!(go_duration(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn an_address_is_told_once_a_day() {
        assert!(first_today("once@example.test"));
        assert!(!first_today("once@example.test"));
        assert!(first_today("other@example.test"));
    }

    #[test]
    fn a_patch_names_what_it_sets_and_what_null_removes() {
        let patch_of = serde_json::json!({ "a": 1, "b": null, "say \"hi\"": null, "provider": "x" });
        let (set, gone) = patch(Some(&patch_of), &["provider"]);
        assert_eq!(set, r#"{"a":1}"#);
        assert_eq!(gone, r#"{"b","say \"hi\""}"#);
        assert_eq!(patch(None, &[]), ("{}".to_owned(), "{}".to_owned()));
    }

    #[test]
    fn metadata_merges_at_the_top_level_and_null_removes() {
        let read = serde_json::json!({ "a": 1, "b": { "x": 1 }, "c": 3 });
        let patch = serde_json::json!({ "b": { "y": 2 }, "c": null, "provider": "x" });
        let out = merged(&read, Some(&patch), &["provider", "providers"]);
        assert_eq!(out, Some(serde_json::json!({ "a": 1, "b": { "y": 2 } })));
        assert_eq!(merged(&read, None, &[]), Some(read.clone()));
        assert_eq!(merged(&read, Some(&serde_json::json!([1])), &[]), None);
    }

    #[test]
    fn an_imported_hash_is_refused_by_its_cost_before_it_is_used() {
        let bcrypt = "$2a$10$abcdefghijklmnopqrstuuJ0WGX6.0nYFKkV2uCFpdeVyf0T5jvTm";
        assert!(imported_hash(bcrypt).is_ok());
        assert!(imported_hash(&bcrypt.replace("$10$", "$31$")).is_err(), "bcrypt of cost 31");
        assert!(imported_hash(&bcrypt[..40]).is_err(), "truncated");
        let argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$\
                     RdescudvJCsgt3ub+b+dWRWJTmaaJObG9XS9wMjOF1Q";
        assert!(imported_hash(argon).is_ok());
        assert!(imported_hash(&argon.replace("m=65536", "m=4194304")).is_err(), "4 GiB");
        assert!(imported_hash(&argon.replace("t=3", "t=11")).is_err());
        assert!(imported_hash(&argon.replace("t=3", "t=4")).is_ok(), "64 MiB four times");
        assert!(imported_hash(&argon.replace("t=3", "t=5")).is_err(), "64 MiB five times");
        assert!(imported_hash(&argon.replace("m=65536,t=3", "m=26214,t=10")).is_ok());
        assert!(imported_hash(&argon.replace("m=65536,t=3", "m=26215,t=10")).is_err());
        assert!(imported_hash(&argon.replace("argon2id", "argon2i")).is_err());
        assert!(imported_hash("plain").is_err());
    }
}
