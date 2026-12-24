//! The runtime API on the sign-in host (auth.md "Endpoints on the sign-in
//! host", "Server API for project backends"):
//!
//! - for SDKs, with an access token: `GET /v1/me`, `PATCH /v1/me/attributes`
//!   (attributes marked `writable_by: user` only);
//! - for project backends, with the environment's secret key
//!   (`Authorization: Bearer oxs_…`): `GET /v1/users/{id}`, `GET /v1/users`,
//!   `PATCH /v1/users/{id}/attributes`, `POST /v1/sessions/verify`.
//!
//! A project only ever sees users who consented to it. Answers and errors
//! are the control plane's: JSON and problem documents, `no-store`.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use http::request::Parts;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::{looks_like_secret_key, sha256};
use crate::enduser::attributes::{self, Writer};
use crate::enduser::limits::address_key;
use crate::enduser::token::access_token;
use crate::enduser::users::{self, Filter};
use crate::enduser::web::Ctx;
use crate::enduser::{ApiHost, Tenant, browser_key, clients, connect, relay};
use crate::error::{AppError, AppResult};
use crate::http::extract::ApiJson;
use crate::repo;
use crate::repo::enduser::{OfEnvironment, SecretKeyOwner};
use crate::state::AppState;
use crate::validation::{Page, TimePageRequest, Validator};

/// Largest JSON body of these calls (50 attributes of up to 8 KiB JSON
/// would not fit; the definitions keep real writes far below).
const BODY_MAX: usize = 64 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/me", get(me))
        .route("/v1/me/attributes", patch(patch_me))
        .route("/v1/users", get(list_users))
        .route("/v1/users/{user_id}", get(get_user))
        .route("/v1/users/{user_id}/attributes", patch(patch_user))
        .route("/v1/sessions/verify", post(verify_session))
        .layer(DefaultBodyLimit::max(BODY_MAX))
}

// ------------------------------------------------------------ secret keys

/// The environment of the request's secret key (`Authorization: Bearer
/// oxs_…`), when the key is this address's: on a project's API host its
/// environment's own, and not sent by a browser; on a sign-in host any of
/// the workspace's (until 0.1.0). Any other is answered like an unknown
/// one. Every server API asks for it, also billing's and the events'.
///
/// Keys are looked up by their SHA-256, so no comparison of the secret
/// itself can leak timing; failures count against the address like `/token`
/// failures (30 a minute, then `429` for a minute).
pub struct ServerKey(pub Arc<SecretKeyOwner>);

impl FromRequestParts<AppState> for ServerKey {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let tenant = parts.extensions.get::<Arc<Tenant>>().cloned().ok_or_else(AppError::not_found)?;
        let api = parts.extensions.get::<ApiHost>().cloned();
        let ip = address_key(crate::http::extract::client_ip(parts, state));
        let key =
            crate::http::extract::bearer(&parts.headers).and_then(Result::ok).filter(|key| looks_like_secret_key(key));
        if let Some(api) = &api
            && browser_key::from_browser(&parts.headers)
        {
            browser_key::tell(state, api, key.unwrap_or(""), ip);
            return Err(AppError::unauthenticated());
        }
        let blocked = state.enduser.limits.token_blocked(ip);
        let found = match key {
            // A blocked address: a key the cache knows goes on (an app's
            // server speaks for many people); anything else is refused at
            // no database.
            Some(key) if blocked => owner_at_blocked(state, key).await?,
            Some(key) => key_owner(state, key).await?,
            None => None,
        };
        let own = found.filter(|owner| match &api {
            Some(api) => api.owns(owner),
            None => owner.workspace_id == tenant.workspace_id,
        });
        match own {
            Some(owner) => Ok(ServerKey(owner)),
            None if blocked => Err(AppError::rate_limited(60)),
            None => {
                state.enduser.limits.token_failed(ip);
                Err(AppError::unauthenticated())
            }
        }
    }
}

/// The environment of a secret key sent from a blocked address: only a key
/// found valid in the last hour is looked up (the normal way, so a revoked
/// one is found revoked); anything else is `None` at no database.
pub async fn owner_at_blocked(state: &AppState, key: &str) -> AppResult<Option<Arc<SecretKeyOwner>>> {
    if !looks_like_secret_key(key) || state.billing.valid_keys.get(&sha256(key.as_bytes())).is_none() {
        return Ok(None);
    }
    key_owner(state, key).await
}

/// Whether `key` is a secret key of the project `project_ref` of the
/// workspace, sent from a blocked address ([`owner_at_blocked`]): what
/// passes it at `/token`.
pub async fn known_key(state: &AppState, workspace_id: Uuid, project_ref: &str, key: &str) -> AppResult<bool> {
    let owner = owner_at_blocked(state, key).await?;
    Ok(owner.is_some_and(|o| o.workspace_id == workspace_id && o.project_ref == project_ref))
}

/// The environment a secret key belongs to, from a cache of 10 seconds.
pub async fn key_owner(state: &AppState, key: &str) -> AppResult<Option<Arc<SecretKeyOwner>>> {
    let hash = sha256(key.as_bytes());
    if let Some(cached) = state.billing.secret_keys.get(&hash) {
        return Ok(cached);
    }
    let epoch = state.billing.secret_keys.epoch();
    let found = repo::enduser::secret_key_owner(&state.db, &hash).await?.map(Arc::new);
    if found.is_some() {
        let keys = &state.billing.valid_keys;
        keys.insert_if_epoch(keys.epoch(), hash, ());
    }
    state.billing.secret_keys.insert_if_epoch(epoch, hash, found.clone());
    Ok(found)
}

/// Whether the request carries a preview environment's secret key, in
/// any of the ways a server API reads one (`Authorization: Bearer`). Its
/// requests see only the accounts that signed in at a preview
/// ([`crate::wsdb::preview_accounts_only`]).
pub async fn preview_key(state: &AppState, headers: &http::HeaderMap, ip: std::net::IpAddr) -> AppResult<bool> {
    let Some(value) = headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Ok(false);
    };
    let Some((_, key)) = value.trim().split_once(' ') else { return Ok(false) };
    let key = key.trim();
    if !looks_like_secret_key(key) {
        return Ok(false);
    }
    // At a blocked address a made-up key costs no lookup.
    let owner = if state.enduser.limits.token_blocked(ip) {
        owner_at_blocked(state, key).await?
    } else {
        key_owner(state, key).await?
    };
    Ok(owner.is_some_and(|owner| owner.environment_kind == "preview"))
}

fn user_id(raw: &str) -> AppResult<Uuid> {
    Uuid::try_parse(raw).map_err(|_| AppError::not_found())
}

// ------------------------------------------------------------ access token

/// The user and project of the request's access token, or `401`.
async fn token_user(state: &AppState, ctx: &Ctx) -> AppResult<(crate::enduser::token::AccessToken, Uuid)> {
    let token = access_token(state, ctx).await?.ok_or_else(AppError::unauthenticated)?;
    let client =
        clients::find(state, ctx.tenant.workspace_id, &token.client_id).await?.ok_or_else(AppError::unauthenticated)?;
    Ok((token, client.row.project_id))
}

/// `GET /v1/me`: the user object; `401` once the token's session ended,
/// the user was banned or withdrew consent (auth.md "Revocation").
async fn me(State(state): State<AppState>, ctx: Ctx) -> AppResult<Json<Value>> {
    let (token, project_id) = token_user(&state, &ctx).await?;
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    users::me(&mut conn, token.user_id, token.session_id, project_id)
        .await?
        .map(Json)
        .ok_or_else(AppError::unauthenticated)
}

/// `PATCH /v1/me/attributes` `{ attributes: { name: value | null } }`.
async fn patch_me(State(state): State<AppState>, ctx: Ctx, ApiJson(body): ApiJson<Value>) -> AppResult<Json<Value>> {
    let (token, project_id) = token_user(&state, &ctx).await?;
    token.writes_to_production()?;
    let requested = attributes::requested(&body, true)?;
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    // The session must still be live, as for `GET /v1/me`.
    if users::me(&mut conn, token.user_id, token.session_id, project_id).await?.is_none() {
        return Err(AppError::unauthenticated());
    }
    let writable = users::writable(&mut conn, token.user_id, requested, Some(project_id), true).await?;
    let person = writable.person.ok_or_else(AppError::unauthenticated)?;
    let writes = attributes::check_all(requested, &writable.definitions, Writer::User)?;
    let user = users::write_attributes(&mut conn, person, &writes, Some(project_id))
        .await?
        .ok_or_else(AppError::unauthenticated)?;
    relay::relay_soon(&state, ctx.tenant.workspace_id);
    Ok(Json(user))
}

// ------------------------------------------------------------ server API

/// `GET /v1/users/{id}`: `404` for a user who has not consented.
async fn get_user(
    State(state): State<AppState>,
    ctx: Ctx,
    ServerKey(key): ServerKey,
    Path(raw): Path<String>,
) -> AppResult<Json<Value>> {
    let id = user_id(&raw)?;
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    users::of_project(&mut conn, id, key.project_id).await?.map(Json).ok_or_else(AppError::not_found)
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    email: Option<String>,
    attribute: Option<String>,
    value: Option<String>,
    cursor: Option<String>,
    limit: Option<String>,
}

/// `GET /v1/users?email=&attribute=&value=&cursor=&limit=` (AT-05).
async fn list_users(
    State(state): State<AppState>,
    ctx: Ctx,
    ServerKey(key): ServerKey,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<Page<Value>>> {
    let mut v = Validator::new();
    let page = TimePageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let email = match q.email.as_deref() {
        Some(raw) => match crate::enduser::web::email(raw) {
            Some(email) => Some(email),
            None => {
                v.error("email", "invalid_format");
                None
            }
        },
        None => None,
    };
    let attribute = attribute_filter(&mut v, q.attribute, q.value);
    v.finish()?;
    let filter =
        Filter { email, attribute, before_joined: page.before, limit: page.fetch_limit(), ..Filter::default() };
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    let rows = users::list_of_project(&mut conn, key.project_id, &filter).await?;
    // A project's account shows when it joined as `created_at`.
    Ok(Json(Page::from_rows_by_time(rows, page, |row| Page::<Value>::json_key(row, "created_at"))))
}

/// `attribute` and `value` come together (auth.md "Filtering").
pub fn attribute_filter(v: &mut Validator, name: Option<String>, value: Option<String>) -> Option<(String, String)> {
    match (name, value) {
        (None, None) => None,
        (Some(name), Some(value)) => {
            let name_ok = name.len() <= 40
                && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !name_ok {
                v.error("attribute", "invalid_format");
            }
            if value.chars().count() > 200 {
                v.error("value", "too_long");
            }
            Some((name, value))
        }
        (Some(_), None) => {
            v.error("value", "required");
            None
        }
        (None, Some(_)) => {
            v.error("attribute", "required");
            None
        }
    }
}

/// The id of a user object (the list's cursor).
pub fn value_id(user: &Value) -> Uuid {
    user.get("id").and_then(Value::as_str).and_then(|s| Uuid::try_parse(s).ok()).unwrap_or_default()
}

/// `PATCH /v1/users/{id}/attributes` `{ attributes: { name: value | null } }`.
async fn patch_user(
    State(state): State<AppState>,
    ctx: Ctx,
    ServerKey(key): ServerKey,
    Path(raw): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<Json<Value>> {
    key.writes_to_production()?;
    let id = user_id(&raw)?;
    let requested = attributes::requested(&body, true)?;
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    let writable = users::writable(&mut conn, id, requested, Some(key.project_id), true).await?;
    // `id` is the account's; what is written is the person's.
    let Some(person) = writable.person.filter(|_| writable.visible) else {
        return Err(AppError::not_found());
    };
    let writes = attributes::check_all(requested, &writable.definitions, Writer::Backend)?;
    let user = users::write_attributes(&mut conn, person, &writes, Some(key.project_id))
        .await?
        .ok_or_else(AppError::not_found)?;
    relay::relay_soon(&state, ctx.tenant.workspace_id);
    Ok(Json(user))
}

#[derive(Debug, Deserialize)]
struct VerifyRequest {
    session_id: Option<String>,
}

/// `POST /v1/sessions/verify` `{ session_id }` (the `sid` claim):
/// `{ active, user_id }`; `user_id` is null when not active.
async fn verify_session(
    State(state): State<AppState>,
    ctx: Ctx,
    ServerKey(key): ServerKey,
    ApiJson(req): ApiJson<VerifyRequest>,
) -> AppResult<Json<Value>> {
    let raw = req.session_id.ok_or_else(|| AppError::field("session_id", "required"))?;
    let Ok(session_id) = Uuid::try_parse(&raw) else {
        return Ok(Json(json!({ "active": false, "user_id": null })));
    };
    let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
    let user = users::session_user(&mut conn, session_id, key.project_id).await?;
    Ok(Json(json!({ "active": user.is_some(), "user_id": user })))
}
