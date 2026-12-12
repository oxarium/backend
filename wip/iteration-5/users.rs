//! Users, credentials, codes, sessions, consents and tokens in a Workspace
//! DB (auth.md "Where things are stored"). SQL only: static statements with
//! bound parameters, every parameter cast to its type in the statement.
//! Secrets arrive here already hashed.

use data_encoding::HEXLOWER;
use uuid::Uuid;

use crate::enduser::store::{self, Db, Row};
use crate::error::{AppError, AppResult};
use crate::repo::enduser::UserCounts;
use crate::state::AppState;

fn bytea(bytes: &[u8]) -> String {
    format!("\\x{}", HEXLOWER.encode(bytes))
}

fn text_array(values: &[&str]) -> String {
    // Values are fixed identifiers (`pwd`, `otp`, scope names): no quoting needed.
    format!("{{{}}}", values.join(","))
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub picture_url: Option<String>,
    pub active: bool,
    pub created_at: i64,
}

fn user(row: &Row, at: usize) -> AppResult<User> {
    Ok(User {
        id: row.uuid(at)?,
        email: row.text(at + 1)?,
        email_verified: row.bool(at + 2),
        name: row.opt(at + 3).map(str::to_owned),
        picture_url: row.opt(at + 4).map(str::to_owned),
        active: row.opt(at + 5) == Some("active"),
        created_at: row.int(at + 6)?,
    })
}

/// How many users the workspace has (asked live, for the slug rule).
pub async fn count(state: &AppState, workspace_id: Uuid) -> AppResult<i64> {
    let mut db = store::connect(state, workspace_id).await?;
    db.one("SELECT count(*)::bigint FROM auth.users", &[]).await?.map_or(Ok(0), |row| row.int(0))
}

pub async fn user_by_email(db: &mut Db, email: &str) -> AppResult<Option<User>> {
    db.one(
        "SELECT u.id::text, u.email, u.email_verified, u.name, u.picture_url, u.status, \
                extract(epoch FROM u.created_at)::bigint \
           FROM auth.users u WHERE u.email = $1::text",
        &[Some(email)],
    )
    .await?
    .map(|row| user(&row, 0))
    .transpose()
}

pub async fn user_by_id(db: &mut Db, id: Uuid) -> AppResult<Option<User>> {
    db.one(
        "SELECT u.id::text, u.email, u.email_verified, u.name, u.picture_url, u.status, \
                extract(epoch FROM u.created_at)::bigint \
           FROM auth.users u WHERE u.id = $1::uuid",
        &[Some(&id.to_string())],
    )
    .await?
    .map(|row| user(&row, 0))
    .transpose()
}

/// The user and the stored password hash, in one statement (the same work
/// for known and unknown addresses).
pub async fn user_with_password(db: &mut Db, email: &str) -> AppResult<Option<(User, Option<String>)>> {
    db.one(
        "SELECT u.id::text, u.email, u.email_verified, u.name, u.picture_url, u.status, \
                extract(epoch FROM u.created_at)::bigint, p.hash \
           FROM auth.users u LEFT JOIN auth_private.passwords p ON p.user_id = u.id WHERE u.email = $1::text",
        &[Some(email)],
    )
    .await?
    .map(|row| Ok((user(&row, 0)?, row.opt(7).map(str::to_owned))))
    .transpose()
}

/// Finds or creates the user of a verified address. `true`: created now.
pub async fn ensure_user(db: &mut Db, email: &str) -> AppResult<(User, bool)> {
    let id = Uuid::now_v7().to_string();
    let created = db
        .q(
            "INSERT INTO auth.users (id, email, email_verified) VALUES ($1::uuid, $2::text, true) \
             ON CONFLICT (email) DO NOTHING RETURNING id::text",
            &[Some(&id), Some(email)],
        )
        .await?;
    let found = user_by_email(db, email).await?.ok_or_else(|| AppError::internal("user vanished after insert"))?;
    Ok((found, !created.is_empty()))
}

/// The address was just proven: `email_verified`, `last_seen_at`.
pub async fn seen(db: &mut Db, user_id: Uuid, verified: bool) -> AppResult<()> {
    db.q(
        "UPDATE auth.users SET last_seen_at = now(), \
                email_verified = email_verified OR $2::boolean, \
                updated_at = CASE WHEN $2::boolean AND NOT email_verified THEN now() ELSE updated_at END \
          WHERE id = $1::uuid",
        &[Some(&user_id.to_string()), Some(if verified { "true" } else { "false" })],
    )
    .await
    .map(|_| ())
}

pub async fn add_identity(db: &mut Db, user_id: Uuid, provider: &str, subject: &str) -> AppResult<()> {
    db.q(
        "INSERT INTO auth.identities (user_id, provider, subject) VALUES ($1::uuid, $2::text, $3::text) \
         ON CONFLICT DO NOTHING",
        &[Some(&user_id.to_string()), Some(provider), Some(subject)],
    )
    .await
    .map(|_| ())
}

/// Stores a password hash. With `sign_out_others`, every session of the
/// user except `keep` ends, and with them their refresh tokens (changing a
/// password signs the user out everywhere else). `true`: there was one before.
pub async fn set_password(
    db: &mut Db,
    user_id: Uuid,
    hash: &str,
    sign_out_others: bool,
    keep: Option<Uuid>,
) -> AppResult<bool> {
    let id = user_id.to_string();
    let had = db
        .one("SELECT 1 FROM auth_private.passwords WHERE user_id = $1::uuid", &[Some(&id)])
        .await?
        .is_some();
    db.q(
        "INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1::uuid, $2::text) \
         ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, updated_at = now()",
        &[Some(&id), Some(hash)],
    )
    .await?;
    if sign_out_others {
        let keep = keep.map(|k| k.to_string());
        db.q(
            "DELETE FROM auth_private.sessions WHERE user_id = $1::uuid AND ($2::uuid IS NULL OR id <> $2::uuid)",
            &[Some(&id), keep.as_deref()],
        )
        .await?;
    }
    Ok(had)
}

// ------------------------------------------------------------------ attempts

pub const ATTEMPT_USER: &str = "password_user";
pub const ATTEMPT_ADDRESS: &str = "password_address";

/// Failures of `key` in the window, and the seconds until the oldest of
/// them leaves it.
pub async fn recent_attempts(db: &mut Db, kind: &str, key: &[u8], window_secs: i64) -> AppResult<(i64, i64)> {
    let row = db
        .one(
            "SELECT count(*)::bigint, \
                    COALESCE(ceil(extract(epoch FROM min(at) + make_interval(secs => $3::double precision) - now())), 0)::bigint \
               FROM auth_private.attempts \
              WHERE kind = $1::text AND key = $2::bytea AND at > now() - make_interval(secs => $3::double precision)",
            &[Some(kind), Some(&bytea(key)), Some(&window_secs.to_string())],
        )
        .await?;
    match row {
        Some(row) => Ok((row.int(0)?, row.int(1)?.max(1))),
        None => Ok((0, 1)),
    }
}

pub async fn record_attempt(db: &mut Db, kind: &str, key: &[u8]) -> AppResult<()> {
    db.q(
        "INSERT INTO auth_private.attempts (kind, key) VALUES ($1::text, $2::bytea)",
        &[Some(kind), Some(&bytea(key))],
    )
    .await
    .map(|_| ())
}

pub async fn clear_attempts(db: &mut Db, kind: &str, key: &[u8]) -> AppResult<()> {
    db.q(
        "DELETE FROM auth_private.attempts WHERE kind = $1::text AND key = $2::bytea",
        &[Some(kind), Some(&bytea(key))],
    )
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ codes

/// Code emails asked for `email`: in the last 60 s, in the last hour.
pub async fn codes_requested(db: &mut Db, email: &str) -> AppResult<(i64, i64)> {
    let row = db
        .one(
            "SELECT count(*) FILTER (WHERE created_at > now() - interval '60 seconds')::bigint, count(*)::bigint \
               FROM auth_private.codes WHERE email = $1::text AND created_at > now() - interval '1 hour'",
            &[Some(email)],
        )
        .await?;
    match row {
        Some(row) => Ok((row.int(0)?, row.int(1)?)),
        None => Ok((0, 0)),
    }
}

pub struct NewCode<'a> {
    pub id: Uuid,
    pub email: &'a str,
    pub purpose: &'a str,
    pub code_hash: &'a [u8],
    pub link_hash: &'a [u8],
    pub browser_hash: &'a [u8],
    pub flow: &'a str,
    pub ttl_secs: i64,
}

/// Stores a code; earlier unused codes of the same address, purpose and
/// browser stop working (the newest email is the one that counts).
pub async fn insert_code(db: &mut Db, c: &NewCode<'_>) -> AppResult<()> {
    let browser = bytea(c.browser_hash);
    db.q(
        "UPDATE auth_private.codes SET consumed_at = now() \
          WHERE email = $1::text AND purpose = $2::text AND browser_hash = $3::bytea AND consumed_at IS NULL",
        &[Some(c.email), Some(c.purpose), Some(&browser)],
    )
    .await?;
    db.q(
        "INSERT INTO auth_private.codes (id, email, purpose, code_hash, link_hash, browser_hash, flow, expires_at) \
         VALUES ($1::uuid, $2::text, $3::text, $4::bytea, $5::bytea, $6::bytea, $7::text, \
                 now() + make_interval(secs => $8::double precision))",
        &[
            Some(&c.id.to_string()),
            Some(c.email),
            Some(c.purpose),
            Some(&bytea(c.code_hash)),
            Some(&bytea(c.link_hash)),
            Some(&browser),
            Some(c.flow),
            Some(&c.ttl_secs.to_string()),
        ],
    )
    .await
    .map(|_| ())
}

pub struct CodeRow {
    pub id: Uuid,
    pub email: String,
    pub purpose: String,
    pub code_hash: Vec<u8>,
    pub link_hash: Vec<u8>,
    pub browser_hash: Vec<u8>,
    pub flow: String,
    pub attempts: i64,
}

fn code(row: &Row) -> AppResult<CodeRow> {
    Ok(CodeRow {
        id: row.uuid(0)?,
        email: row.text(1)?,
        purpose: row.text(2)?,
        code_hash: row.bytes(3)?,
        link_hash: row.bytes(4)?,
        browser_hash: row.bytes(5)?,
        flow: row.text(6)?,
        attempts: row.int(7)?,
    })
}

/// The live code of an address for this browser, locked (call inside a
/// transaction).
pub async fn lock_latest_code(db: &mut Db, email: &str, purpose: &str, browser_hash: &[u8]) -> AppResult<Option<CodeRow>> {
    db.one(
        "SELECT id::text, email, purpose, code_hash, link_hash, browser_hash, flow, attempts::bigint \
           FROM auth_private.codes \
          WHERE email = $1::text AND purpose = $2::text AND browser_hash = $3::bytea \
            AND consumed_at IS NULL AND expires_at > now() \
          ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
        &[Some(email), Some(purpose), Some(&bytea(browser_hash))],
    )
    .await?
    .map(|row| code(&row))
    .transpose()
}

/// A live code by id (the magic link), locked.
pub async fn lock_code(db: &mut Db, id: Uuid) -> AppResult<Option<CodeRow>> {
    db.one(
        "SELECT id::text, email, purpose, code_hash, link_hash, browser_hash, flow, attempts::bigint \
           FROM auth_private.codes \
          WHERE id = $1::uuid AND consumed_at IS NULL AND expires_at > now() FOR UPDATE",
        &[Some(&id.to_string())],
    )
    .await?
    .map(|row| code(&row))
    .transpose()
}

/// Counts a wrong guess; the code is burned at `max` of them.
pub async fn code_failed(db: &mut Db, id: Uuid, max: i64) -> AppResult<()> {
    db.q(
        "UPDATE auth_private.codes SET attempts = attempts + 1, \
                consumed_at = CASE WHEN attempts + 1 >= $2::integer THEN now() ELSE consumed_at END \
          WHERE id = $1::uuid",
        &[Some(&id.to_string()), Some(&max.to_string())],
    )
    .await
    .map(|_| ())
}

pub async fn consume_code(db: &mut Db, id: Uuid) -> AppResult<()> {
    db.q("UPDATE auth_private.codes SET consumed_at = now() WHERE id = $1::uuid", &[Some(&id.to_string())])
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ sessions

#[derive(Clone, Debug)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub auth_time: i64,
    pub amr: Vec<String>,
}

fn session(row: &Row, at: usize) -> AppResult<Session> {
    Ok(Session {
        id: row.uuid(at)?,
        user_id: row.uuid(at + 1)?,
        auth_time: row.int(at + 2)?,
        amr: row.opt(at + 3).unwrap_or("").split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect(),
    })
}

pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub token_hash: &'a [u8],
    pub amr: &'a [&'a str],
    pub ip: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub ttl_secs: i64,
}

pub async fn create_session(db: &mut Db, s: &NewSession<'_>) -> AppResult<Session> {
    let id = Uuid::now_v7();
    let row = db
        .one(
            "INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, ip, user_agent, expires_at) \
             VALUES ($1::uuid, $2::uuid, $3::bytea, $4::text[], $5::text, $6::text, \
                     now() + make_interval(secs => $7::double precision)) \
             RETURNING id::text, user_id::text, extract(epoch FROM auth_time)::bigint, array_to_string(amr, ',')",
            &[
                Some(&id.to_string()),
                Some(&s.user_id.to_string()),
                Some(&bytea(s.token_hash)),
                Some(&text_array(s.amr)),
                s.ip,
                s.user_agent,
                Some(&s.ttl_secs.to_string()),
            ],
        )
        .await?
        .ok_or_else(|| AppError::internal("session insert returned nothing"))?;
    session(&row, 0)
}

/// The live session behind a cookie and its user. The expiry slides: it is
/// pushed out when the session was last seen more than an hour ago.
pub async fn session_by_token(db: &mut Db, token_hash: &[u8], ttl_secs: i64) -> AppResult<Option<(Session, User)>> {
    let Some(row) = db
        .one(
            "SELECT s.id::text, s.user_id::text, extract(epoch FROM s.auth_time)::bigint, array_to_string(s.amr, ','), \
                    u.id::text, u.email, u.email_verified, u.name, u.picture_url, u.status, \
                    extract(epoch FROM u.created_at)::bigint, (s.last_seen_at < now() - interval '1 hour') \
               FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
              WHERE s.token_hash = $1::bytea AND s.expires_at > now()",
            &[Some(&bytea(token_hash))],
        )
        .await?
    else {
        return Ok(None);
    };
    let found = (session(&row, 0)?, user(&row, 4)?);
    if row.bool(11) {
        db.q(
            "UPDATE auth_private.sessions SET last_seen_at = now(), \
                    expires_at = now() + make_interval(secs => $2::double precision) WHERE id = $1::uuid",
            &[Some(&found.0.id.to_string()), Some(&ttl_secs.to_string())],
        )
        .await?;
    }
    Ok(Some(found))
}

/// Whether session `sid` of `user_id` is still open and the user active.
pub async fn session_user(db: &mut Db, sid: Uuid, user_id: Uuid) -> AppResult<Option<User>> {
    db.one(
        "SELECT u.id::text, u.email, u.email_verified, u.name, u.picture_url, u.status, \
                extract(epoch FROM u.created_at)::bigint \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
          WHERE s.id = $1::uuid AND s.user_id = $2::uuid AND s.expires_at > now() AND u.status = 'active'",
        &[Some(&sid.to_string()), Some(&user_id.to_string())],
    )
    .await?
    .map(|row| user(&row, 0))
    .transpose()
}

/// Ends a session; its refresh tokens and unused codes go with it.
pub async fn delete_session(db: &mut Db, id: Uuid) -> AppResult<()> {
    db.q("DELETE FROM auth_private.sessions WHERE id = $1::uuid", &[Some(&id.to_string())]).await.map(|_| ())
}

// ------------------------------------------------------------------ consents

/// Whether the user already uses the project (and notes this use).
pub async fn touch_consent(db: &mut Db, user_id: Uuid, project_id: Uuid) -> AppResult<bool> {
    let rows = db
        .q(
            "UPDATE auth.consents SET last_seen_at = now() WHERE user_id = $1::uuid AND project_id = $2::uuid \
             RETURNING 1",
            &[Some(&user_id.to_string()), Some(&project_id.to_string())],
        )
        .await?;
    Ok(!rows.is_empty())
}

/// Stores a consent and, in the same transaction, the `user.created` event
/// for that project's webhooks (auth.md "Webhooks": first consent).
pub async fn grant_consent(db: &mut Db, user_id: Uuid, project_id: Uuid, scopes: &[&str]) -> AppResult<()> {
    let (user, project) = (user_id.to_string(), project_id.to_string());
    db.begin().await?;
    let work = async {
        let inserted = db
            .q(
                "INSERT INTO auth.consents (user_id, project_id, scopes) VALUES ($1::uuid, $2::uuid, $3::text[]) \
                 ON CONFLICT (user_id, project_id) DO NOTHING RETURNING 1",
                &[Some(&user), Some(&project), Some(&text_array(scopes))],
            )
            .await?;
        if !inserted.is_empty() {
            db.q(
                "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
                 SELECT $1::uuid, 'user.created', $2::uuid, u.id, \
                        jsonb_build_object('user', jsonb_build_object('id', u.id, 'email', u.email, \
                            'email_verified', u.email_verified, 'name', u.name, 'picture', u.picture_url, \
                            'status', u.status, 'attributes', '{}'::jsonb)) \
                   FROM auth.users u WHERE u.id = $3::uuid",
                &[Some(&Uuid::now_v7().to_string()), Some(&project), Some(&user)],
            )
            .await?;
        }
        Ok::<_, AppError>(())
    };
    match work.await {
        Ok(()) => db.commit().await,
        Err(err) => {
            db.rollback().await;
            Err(err)
        }
    }
}

/// Tells the views which project each `project_<ref>` role belongs to.
pub async fn sync_project_roles(db: &mut Db, roles: &[(String, Uuid)]) -> AppResult<()> {
    for (role, project_id) in roles.iter().take(500) {
        db.q(
            "INSERT INTO auth.project_roles (role, project_id) VALUES ($1::text, $2::uuid) \
             ON CONFLICT (role) DO UPDATE SET project_id = EXCLUDED.project_id",
            &[Some(role), Some(&project_id.to_string())],
        )
        .await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ authorization codes

pub struct NewGrant<'a> {
    pub code_hash: &'a [u8],
    pub client_id: &'a str,
    pub project_id: Uuid,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub scope: &'a str,
    pub nonce: Option<&'a str>,
    pub env: &'a str,
    pub ttl_secs: i64,
}

pub async fn insert_grant(db: &mut Db, g: &NewGrant<'_>) -> AppResult<()> {
    db.q(
        "INSERT INTO auth_private.grants (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, \
                user_id, session_id, scope, nonce, env, expires_at) \
         VALUES ($1::bytea, $2::uuid, $3::text, $4::uuid, $5::text, $6::text, $7::uuid, $8::uuid, $9::text, \
                 $10::text, $11::text, now() + make_interval(secs => $12::double precision))",
        &[
            Some(&bytea(g.code_hash)),
            Some(&Uuid::now_v7().to_string()),
            Some(g.client_id),
            Some(&g.project_id.to_string()),
            Some(g.redirect_uri),
            Some(g.code_challenge),
            Some(&g.user_id.to_string()),
            Some(&g.session_id.to_string()),
            Some(g.scope),
            g.nonce,
            Some(g.env),
            Some(&g.ttl_secs.to_string()),
        ],
    )
    .await
    .map(|_| ())
}

pub struct Grant {
    pub family_id: Uuid,
    pub client_id: String,
    pub project_id: Uuid,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub scope: String,
    pub nonce: Option<String>,
    pub env: String,
}

/// What became of a presented authorization code.
pub enum GrantUse {
    /// Unused and live: it is now used.
    Fresh(Box<Grant>),
    /// Used before: the tokens issued from it are revoked.
    Replayed,
    Unknown,
}

/// Uses an authorization code once. A second use revokes the refresh tokens
/// the first one produced.
pub async fn use_grant(db: &mut Db, code_hash: &[u8]) -> AppResult<GrantUse> {
    let hash = bytea(code_hash);
    let fresh = db
        .one(
            "UPDATE auth_private.grants SET consumed_at = now() \
              WHERE code_hash = $1::bytea AND consumed_at IS NULL AND expires_at > now() \
          RETURNING family_id::text, client_id, project_id::text, redirect_uri, code_challenge, user_id::text, \
                    session_id::text, scope, nonce, env",
            &[Some(&hash)],
        )
        .await?;
    if let Some(row) = fresh {
        return Ok(GrantUse::Fresh(Box::new(Grant {
            family_id: row.uuid(0)?,
            client_id: row.text(1)?,
            project_id: row.uuid(2)?,
            redirect_uri: row.text(3)?,
            code_challenge: row.text(4)?,
            user_id: row.uuid(5)?,
            session_id: row.uuid(6)?,
            scope: row.text(7)?,
            nonce: row.opt(8).map(str::to_owned),
            env: row.text(9)?,
        })));
    }
    let replayed = db
        .q(
            "DELETE FROM auth_private.refresh_tokens r USING auth_private.grants g \
              WHERE g.code_hash = $1::bytea AND g.consumed_at IS NOT NULL AND r.family_id = g.family_id RETURNING 1",
            &[Some(&hash)],
        )
        .await?;
    let known = !replayed.is_empty()
        || db
            .one(
                "SELECT 1 FROM auth_private.grants WHERE code_hash = $1::bytea AND consumed_at IS NOT NULL",
                &[Some(&hash)],
            )
            .await?
            .is_some();
    Ok(if known { GrantUse::Replayed } else { GrantUse::Unknown })
}

// ------------------------------------------------------------------ refresh tokens

pub struct NewRefresh<'a> {
    pub family_id: Uuid,
    pub token_hash: &'a [u8],
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub client_id: &'a str,
    pub project_id: Uuid,
    pub scope: &'a str,
    pub env: &'a str,
    pub confidential: bool,
    pub ttl_secs: i64,
}

pub async fn insert_refresh(db: &mut Db, r: &NewRefresh<'_>) -> AppResult<()> {
    db.q(
        "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                project_id, scope, env, confidential, expires_at) \
         VALUES ($1::uuid, $2::uuid, $3::bytea, $4::uuid, $5::uuid, $6::text, $7::uuid, $8::text, $9::text, \
                 $10::boolean, now() + make_interval(secs => $11::double precision))",
        &[
            Some(&Uuid::now_v7().to_string()),
            Some(&r.family_id.to_string()),
            Some(&bytea(r.token_hash)),
            Some(&r.user_id.to_string()),
            Some(&r.session_id.to_string()),
            Some(r.client_id),
            Some(&r.project_id.to_string()),
            Some(r.scope),
            Some(r.env),
            Some(if r.confidential { "true" } else { "false" }),
            Some(&r.ttl_secs.to_string()),
        ],
    )
    .await
    .map(|_| ())
}

pub struct Refresh {
    pub id: Uuid,
    pub family_id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub client_id: String,
    pub project_id: Uuid,
    pub scope: String,
    pub env: String,
    pub confidential: bool,
    pub expired: bool,
    /// Seconds since it was rotated; `None`: never used.
    pub rotated_secs_ago: Option<i64>,
}

/// A refresh token by its hash, locked (call inside a transaction).
pub async fn lock_refresh(db: &mut Db, token_hash: &[u8]) -> AppResult<Option<Refresh>> {
    let Some(row) = db
        .one(
            "SELECT id::text, family_id::text, user_id::text, session_id::text, client_id, project_id::text, scope, \
                    env, confidential, expires_at <= now(), \
                    floor(extract(epoch FROM now() - rotated_at))::bigint \
               FROM auth_private.refresh_tokens WHERE token_hash = $1::bytea FOR UPDATE",
            &[Some(&bytea(token_hash))],
        )
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(Refresh {
        id: row.uuid(0)?,
        family_id: row.uuid(1)?,
        user_id: row.uuid(2)?,
        session_id: row.uuid(3)?,
        client_id: row.text(4)?,
        project_id: row.uuid(5)?,
        scope: row.text(6)?,
        env: row.text(7)?,
        confidential: row.bool(8),
        expired: row.bool(9),
        rotated_secs_ago: row.opt_int(10),
    }))
}

pub async fn mark_rotated(db: &mut Db, id: Uuid) -> AppResult<()> {
    db.q("UPDATE auth_private.refresh_tokens SET rotated_at = now() WHERE id = $1::uuid", &[Some(&id.to_string())])
        .await
        .map(|_| ())
}

/// Deletes every refresh token of a family.
pub async fn revoke_family(db: &mut Db, family_id: Uuid) -> AppResult<()> {
    db.q("DELETE FROM auth_private.refresh_tokens WHERE family_id = $1::uuid", &[Some(&family_id.to_string())])
        .await
        .map(|_| ())
}

/// The family of a refresh token of `client_id`, by hash (for `/revoke`).
pub async fn refresh_family(db: &mut Db, token_hash: &[u8], client_id: &str) -> AppResult<Option<Uuid>> {
    db.one(
        "SELECT family_id::text FROM auth_private.refresh_tokens WHERE token_hash = $1::bytea AND client_id = $2::text",
        &[Some(&bytea(token_hash)), Some(client_id)],
    )
    .await?
    .map(|row| row.uuid(0))
    .transpose()
}

// ------------------------------------------------------------------ numbers and housekeeping

fn counts(row: &Row, at: usize) -> AppResult<UserCounts> {
    Ok(UserCounts { total: row.int(at)?, new_7d: row.int(at + 1)?, active_7d: row.int(at + 2)?, banned: row.int(at + 3)? })
}

/// The workspace's user counts and those of each project that has users.
pub async fn user_counts(db: &mut Db) -> AppResult<(UserCounts, Vec<(Uuid, UserCounts)>)> {
    let total = db
        .one(
            "SELECT count(*)::bigint, count(*) FILTER (WHERE created_at > now() - interval '7 days')::bigint, \
                    count(*) FILTER (WHERE last_seen_at > now() - interval '7 days')::bigint, \
                    count(*) FILTER (WHERE status = 'banned')::bigint FROM auth.users",
            &[],
        )
        .await?
        .map(|row| counts(&row, 0))
        .transpose()?
        .unwrap_or_default();
    let rows = db
        .q(
            "SELECT c.project_id::text, count(*)::bigint, \
                    count(*) FILTER (WHERE c.granted_at > now() - interval '7 days')::bigint, \
                    count(*) FILTER (WHERE c.last_seen_at > now() - interval '7 days')::bigint, \
                    count(*) FILTER (WHERE u.status = 'banned')::bigint \
               FROM auth.consents c JOIN auth.users u ON u.id = c.user_id GROUP BY c.project_id LIMIT 1000",
            &[],
        )
        .await?;
    let mut projects = Vec::with_capacity(rows.len());
    for row in &rows {
        projects.push((row.uuid(0)?, counts(row, 1)?));
    }
    Ok((total, projects))
}

/// Deletes what has expired. Runs now and then on a connection that is open
/// anyway: a sleeping Workspace DB is never woken for housekeeping.
pub async fn sweep(db: &mut Db) -> AppResult<()> {
    for sql in [
        "DELETE FROM auth_private.codes WHERE created_at < now() - interval '2 hours'",
        "DELETE FROM auth_private.grants WHERE expires_at < now() - interval '1 hour'",
        "DELETE FROM auth_private.refresh_tokens WHERE expires_at < now()",
        "DELETE FROM auth_private.sessions WHERE expires_at < now()",
        "DELETE FROM auth_private.attempts WHERE at < now() - interval '1 day'",
    ] {
        db.q(sql, &[]).await?;
    }
    Ok(())
}
