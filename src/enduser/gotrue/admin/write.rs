//! The admin calls that change accounts (auth.md "Phase A admin calls
//! (A5)"): what their bodies may hold, and `createUser`. What each one
//! changes is decided by the functions that the sign-up, the console and the
//! importer use too (docs/auth-parity.md section 4).

use argon2::password_hash::phc::PasswordHash;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::super::signup::{Refused, refused_answer};
use super::super::{Error, answer_raw, body};
use super::{USER_BY_ID, project_of};
use crate::enduser::store::{self, KeyAccount, NewAccount};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{connect, signin, token};
use crate::params;
use crate::password;
use crate::state::AppState;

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
    pub email_confirm: bool,
    pub phone_confirm: bool,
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
    if b.phone.as_deref().is_some_and(|p| !p.is_empty()) || b.phone_confirm {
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
/// [`ARGON2_M_MAX`], [`ARGON2_T_MAX`] and [`ARGON2_P_MAX`]. Its cost is
/// read here, before it is stored.
fn imported_hash(hash: &str) -> Result<(), Error> {
    if password::is_bcrypt(hash) {
        return Ok(());
    }
    let refused =
        || bad("password_hash must be bcrypt (cost 4 to 14) or Argon2id (m up to 65536, t up to 10, p up to 4)");
    let parsed = PasswordHash::new(hash).map_err(|_| refused())?;
    let get = |name: &str| parsed.params.get_decimal(name);
    let fits = parsed.algorithm.as_str() == "argon2id"
        && parsed.version == Some(19)
        && parsed.salt.is_some()
        && parsed.hash.as_ref().is_some_and(|h| (16..=64).contains(&h.len()))
        && get("m").is_some_and(|m| (8..=ARGON2_M_MAX).contains(&m))
        && get("t").is_some_and(|t| (1..=ARGON2_T_MAX).contains(&t))
        && get("p").is_some_and(|p| (1..=ARGON2_P_MAX).contains(&p));
    if fits { Ok(()) } else { Err(refused()) }
}

/// `POST /admin/users`: `createUser`. One transaction, announced with
/// `user.created`; no mail.
pub(super) async fn create_user(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    match create(&state, &ctx, &raw_body).await {
        Ok(user) => answer_raw(StatusCode::OK, user),
        Err(refused) => refused_answer(refused),
    }
}

async fn create(state: &AppState, ctx: &Ctx, raw_body: &[u8]) -> Result<Box<serde_json::value::RawValue>, Refused> {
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
            Some(state.passwords.hash(password.to_owned()).await?)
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
        key: Some(KeyAccount { id, confirm: b.email_confirm, app_metadata: &app_metadata, banned_until }),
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
    let user: Option<Box<serde_json::value::RawValue>> = conn.query_opt(&USER_BY_ID, params![project, made.id]).await?;
    Ok(user.ok_or_else(Error::unavailable)?)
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
        assert!(imported_hash(&argon.replace("argon2id", "argon2i")).is_err());
        assert!(imported_hash("plain").is_err());
    }
}
