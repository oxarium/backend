//! The GitHub App (compute.md "GitHub"): registering the instance's app
//! through GitHub's manifest flow, linking installations to workspaces and
//! repositories to projects, and the webhook receiver that turns pushes and
//! pull requests into deployments.
//!
//! Every state that crosses GitHub is signed (HMAC-SHA-256), bound to the
//! account that asked for it, good for ten minutes and usable once. The
//! app's private key, webhook secret and client secret are sealed and never
//! leave this module. GitHub is reached through the outbound client only.

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::model::SourceInput;
use crate::crypto::Aad;
use crate::domain::Actor;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::outbound;
use crate::policy::{Action, workspace_access};
use crate::principal::{AccountPrincipal, Caller, Principal};
use crate::repo::{self, audit::Resource, github::LinkRow};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

type HmacSha256 = Hmac<Sha256>;

const APP_SECRET: &str = "github-app";
const STATE_KEY: &str = "github-state-key";
const STATE_VALID: time::Duration = time::Duration::minutes(10);
pub const WEBHOOK_BODY_MAX: usize = 1 << 20;

fn not_configured() -> AppError {
    AppError::conflict(ErrorCode::GithubNotConfigured, "No GitHub App is registered on this instance.")
}

fn not_linked() -> AppError {
    AppError::conflict(ErrorCode::RepositoryNotLinked, "The project has no linked repository.")
}

fn state_invalid() -> AppError {
    AppError::unprocessable(
        ErrorCode::GithubStateInvalid,
        "The state is unknown, used, expired or was issued to another account.",
    )
}

fn upstream(what: &str) -> AppError {
    AppError::new(
        hyper::StatusCode::BAD_GATEWAY,
        ErrorCode::for_status(hyper::StatusCode::BAD_GATEWAY),
        format!("GitHub did not answer as expected ({what})."),
    )
}

// ------------------------------------------------------------------- state

async fn state_key(state: &AppState) -> AppResult<[u8; 32]> {
    state
        .compute
        .github_state_key
        .get_or_try_init(|| async {
            let aad = || Aad::InstanceSecret { name: STATE_KEY };
            if repo::registry::secret(&state.db, STATE_KEY).await?.is_none() {
                let sealed = state.keyring.seal(&crate::crypto::random_array::<32>()?, aad())?;
                repo::registry::init_secret(&state.db, STATE_KEY, &sealed).await?;
            }
            let (key_id, blob) = repo::registry::secret(&state.db, STATE_KEY)
                .await?
                .ok_or_else(|| AppError::internal("the GitHub state key vanished"))?;
            <[u8; 32]>::try_from(state.keyring.open(&key_id, &blob, aad())?.as_slice()).map_err(AppError::internal)
        })
        .await
        .copied()
}

fn sign(key: &[u8; 32], payload: &str) -> AppResult<Vec<u8>> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).map_err(AppError::internal)?;
    mac.update(payload.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

/// A state for `purpose`, bound to the account (and workspace).
async fn issue_state(state: &AppState, purpose: &str, account: Uuid, workspace: Option<Uuid>) -> AppResult<String> {
    let nonce = crate::crypto::new_opaque_token()?;
    let expires = OffsetDateTime::now_utc() + STATE_VALID;
    let workspace_text = workspace.map_or_else(|| "-".to_owned(), |w| w.simple().to_string());
    let payload = format!("{purpose}|{}|{workspace_text}|{}|{nonce}", account.simple(), expires.unix_timestamp());
    let mac = sign(&state_key(state).await?, &payload)?;
    Ok(format!("{}.{}", BASE64URL_NOPAD.encode(payload.as_bytes()), BASE64URL_NOPAD.encode(&mac)))
}

/// Checks signature, purpose, account and expiry, then uses the nonce.
/// Every failure is the same `422 github_state_invalid`.
async fn take_state(state: &AppState, text: &str, purpose: &str, account: Uuid) -> AppResult<Option<Uuid>> {
    if text.len() > 400 {
        return Err(state_invalid());
    }
    let (payload, mac) = text.split_once('.').ok_or_else(state_invalid)?;
    let payload = BASE64URL_NOPAD
        .decode(payload.as_bytes())
        .ok()
        .and_then(|p| String::from_utf8(p).ok())
        .ok_or_else(state_invalid)?;
    let mac = BASE64URL_NOPAD.decode(mac.as_bytes()).map_err(|_| state_invalid())?;
    let mut expected = <HmacSha256 as KeyInit>::new_from_slice(&state_key(state).await?).map_err(AppError::internal)?;
    expected.update(payload.as_bytes());
    // Constant time.
    expected.verify_slice(&mac).map_err(|_| state_invalid())?;
    let parts: Vec<&str> = payload.split('|').collect();
    let [p, a, w, expires, nonce] = parts.as_slice() else { return Err(state_invalid()) };
    let workspace = if *w == "-" { None } else { Some(Uuid::try_parse(w).map_err(|_| state_invalid())?) };
    let expires_at = expires
        .parse::<i64>()
        .ok()
        .and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok())
        .filter(|at| *at > OffsetDateTime::now_utc());
    let Some(expires_at) = expires_at else { return Err(state_invalid()) };
    if *p != purpose || Uuid::try_parse(a).ok() != Some(account) {
        return Err(state_invalid());
    }
    let stored = repo::github::consume_state(&state.db, nonce, purpose, account, workspace, expires_at)
        .await?
        .ok_or_else(state_invalid)?;
    if stored != workspace {
        return Err(state_invalid());
    }
    Ok(workspace)
}

// --------------------------------------------------------------------- app

/// The registered app with its secrets (sealed at rest).
#[derive(Clone, Deserialize, Serialize)]
struct AppRecord {
    app_id: i64,
    slug: String,
    html_url: String,
    private_key: String,
    webhook_secret: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    registered_at: String,
}

#[derive(Debug, Serialize)]
pub struct GithubApp {
    pub app_id: i64,
    pub slug: String,
    pub html_url: String,
    pub registered_at: String,
}

async fn app_record(state: &AppState) -> AppResult<Option<AppRecord>> {
    let Some((key_id, blob)) = repo::registry::secret(&state.db, APP_SECRET).await? else { return Ok(None) };
    let plain = state.keyring.open(&key_id, &blob, Aad::InstanceSecret { name: APP_SECRET })?;
    serde_json::from_slice(&plain).map(Some).map_err(AppError::internal)
}

/// `true` when the instance has a GitHub App (`Meta.features: github`).
pub async fn registered(state: &AppState) -> bool {
    matches!(repo::registry::secret(&state.db, APP_SECRET).await, Ok(Some(_)))
}

fn public(app: &AppRecord) -> GithubApp {
    GithubApp {
        app_id: app.app_id,
        slug: app.slug.clone(),
        html_url: app.html_url.clone(),
        registered_at: app.registered_at.clone(),
    }
}

pub async fn get_app(state: &AppState) -> AppResult<GithubApp> {
    app_record(state).await?.as_ref().map(public).ok_or_else(AppError::not_found)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// The hand-off page and its nonce: one form to GitHub with the manifest,
/// submitted by a nonce'd script. Nothing else is on it.
pub async fn manifest_page(state: &AppState, operator: &AccountPrincipal) -> AppResult<(String, String)> {
    if app_record(state).await?.is_some() {
        return Err(AppError::conflict(ErrorCode::Conflict, "A GitHub App is already registered."));
    }
    let token = issue_state(state, "app", operator.account_id, None).await?;
    let dashboard = state.config.public_dashboard_url.trim_end_matches('/');
    let api = state.config.compute.public_api_url.as_deref().unwrap_or(dashboard);
    let manifest = json!({
        "name": "Oxarium",
        "url": dashboard,
        "hook_attributes": { "url": format!("{api}/webhooks/github"), "active": true },
        "redirect_url": format!("{dashboard}/servers/github"),
        "setup_url": format!("{dashboard}/github/setup"),
        "public": false,
        "default_permissions": { "contents": "read", "metadata": "read", "pull_requests": "write", "statuses": "write" },
        "default_events": ["push", "pull_request", "delete"],
    });
    let nonce = BASE64URL_NOPAD.encode(&crate::crypto::random_array::<16>()?);
    let action = format!("{}/settings/apps/new?state={token}", state.config.compute.github_url);
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Continue to GitHub</title></head><body>\
         <form id=\"f\" method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"manifest\" value=\"{}\">\
         <button type=\"submit\">Continue to GitHub</button></form>\
         <script nonce=\"{nonce}\">document.getElementById('f').submit()</script></body></html>",
        escape(&action),
        escape(&manifest.to_string()),
    );
    Ok((page, nonce))
}

#[derive(Debug, Default, Deserialize)]
pub struct RegisterAppRequest {
    pub code: Option<String>,
    pub state: Option<String>,
}

/// Step 2 of the manifest flow: exchanges the code and seals what GitHub
/// answers.
pub async fn register_app(
    state: &AppState,
    operator: &AccountPrincipal,
    caller: &Caller,
    req: RegisterAppRequest,
) -> AppResult<GithubApp> {
    let code = req.code.as_deref().ok_or_else(|| AppError::field("code", "required"))?;
    if code.is_empty() || code.len() > 200 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(AppError::field("code", "invalid_format"));
    }
    let token = req.state.as_deref().ok_or_else(|| AppError::field("state", "required"))?;
    take_state(state, token, "app", operator.account_id).await?;
    if app_record(state).await?.is_some() {
        return Err(AppError::conflict(ErrorCode::Conflict, "A GitHub App is already registered."));
    }
    let url = format!("{}/app-manifests/{code}/conversions", state.config.compute.github_api_url);
    let answer = call(state, outbound::Request::post(&url, "application/json", "")).await?;
    let text = |key: &str| answer.get(key).and_then(Value::as_str).map(str::to_owned);
    let (Some(app_id), Some(slug), Some(private_key), Some(webhook_secret)) =
        (answer.get("id").and_then(Value::as_i64), text("slug"), text("pem"), text("webhook_secret"))
    else {
        return Err(upstream("app manifest conversion"));
    };
    // The key must sign before it is stored.
    app_jwt(app_id, &private_key)?;
    let record = AppRecord {
        app_id,
        slug: slug.chars().take(100).collect(),
        html_url: text("html_url").unwrap_or_default().chars().take(300).collect(),
        private_key,
        webhook_secret,
        client_id: text("client_id"),
        client_secret: text("client_secret"),
        registered_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(AppError::internal)?,
    };
    let plain = serde_json::to_vec(&record).map_err(AppError::internal)?;
    let sealed = state.keyring.seal(&plain, Aad::InstanceSecret { name: APP_SECRET })?;
    repo::github::put_secret(&state.db, APP_SECRET, &sealed).await?;
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(None, "github.app_registered")
            .meta(json!({ "app_id": app_id, "slug": record.slug })),
    )
    .await?;
    Ok(public(&record))
}

pub async fn delete_app(state: &AppState, caller: &Caller, confirm_name: Option<&str>) -> AppResult<()> {
    let app = app_record(state).await?.ok_or_else(AppError::not_found)?;
    if confirm_name != Some(app.slug.as_str()) {
        return Err(AppError::field("confirm_name", "mismatch"));
    }
    repo::github::delete_secret(&state.db, APP_SECRET).await?;
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller).event(None, "github.app_removed").meta(json!({ "slug": app.slug })),
    )
    .await?;
    Ok(())
}

// ------------------------------------------------------------- GitHub API

/// DER of a PEM private key (`RSA PRIVATE KEY` or `PRIVATE KEY`).
fn pem_der(pem: &str) -> Option<(bool, Vec<u8>)> {
    let pkcs1 = pem.contains("BEGIN RSA PRIVATE KEY");
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    BASE64.decode(body.as_bytes()).ok().map(|der| (pkcs1, der))
}

/// The app's own token (RS256, 9 minutes).
fn app_jwt(app_id: i64, private_key: &str) -> AppResult<String> {
    let bad = || AppError::internal("the GitHub App key cannot sign");
    let (pkcs1, der) = pem_der(private_key).ok_or_else(bad)?;
    let key =
        if pkcs1 { ring::signature::RsaKeyPair::from_der(&der) } else { ring::signature::RsaKeyPair::from_pkcs8(&der) }
            .map_err(|_| bad())?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let head = BASE64URL_NOPAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = BASE64URL_NOPAD
        .encode(json!({ "iat": now - 60, "exp": now + 540, "iss": app_id.to_string() }).to_string().as_bytes());
    let signing = format!("{head}.{claims}");
    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(&ring::signature::RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), signing.as_bytes(), &mut signature)
        .map_err(|_| bad())?;
    Ok(format!("{signing}.{}", BASE64URL_NOPAD.encode(&signature)))
}

/// One request to GitHub's API; a JSON answer of a 2xx status.
async fn call(state: &AppState, request: outbound::Request<'_>) -> AppResult<Value> {
    let request = request
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "oxarium")
        .header("x-github-api-version", "2022-11-28");
    let response = outbound::fetch(state, request).await.map_err(|err| {
        tracing::warn!(error = %err, "a GitHub request failed");
        upstream("request failed")
    })?;
    if !response.status.is_success() {
        tracing::warn!(status = %response.status, "GitHub answered an error");
        return Err(upstream(response.status.as_str()));
    }
    Ok(response.json().unwrap_or(Value::Null))
}

async fn app_get(state: &AppState, app: &AppRecord, path: &str) -> AppResult<Value> {
    let url = format!("{}{path}", state.config.compute.github_api_url);
    let bearer = format!("Bearer {}", app_jwt(app.app_id, &app.private_key)?);
    call(state, outbound::Request::get(&url).header("authorization", bearer)).await
}

/// A token of the installation, optionally limited to one repository with
/// read access to its contents (what a builder clones with).
async fn installation_token(
    state: &AppState,
    app: &AppRecord,
    installation_id: i64,
    only: Option<&str>,
) -> AppResult<String> {
    let url = format!("{}/app/installations/{installation_id}/access_tokens", state.config.compute.github_api_url);
    let body = match only.and_then(|full| full.split_once('/')) {
        Some((_, name)) => json!({ "repositories": [name], "permissions": { "contents": "read" } }).to_string(),
        None => "{}".to_owned(),
    };
    let bearer = format!("Bearer {}", app_jwt(app.app_id, &app.private_key)?);
    let answer =
        call(state, outbound::Request::post(&url, "application/json", body).header("authorization", bearer)).await?;
    answer.get("token").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| upstream("installation token"))
}

async fn installation_get(state: &AppState, app: &AppRecord, installation_id: i64, path: &str) -> AppResult<Value> {
    let token = installation_token(state, app, installation_id, None).await?;
    let url = format!("{}{path}", state.config.compute.github_api_url);
    call(state, outbound::Request::get(&url).header("authorization", format!("Bearer {token}"))).await
}

pub fn is_repository(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty() && p != "." && p != ".." && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    name.len() <= 200 && name.split_once('/').is_some_and(|(owner, repo)| part(owner) && part(repo))
}

// ----------------------------------------------------------- installations

#[derive(Debug, Serialize)]
pub struct Installation {
    pub installation_id: i64,
    pub workspace_id: Uuid,
    pub account_login: String,
    pub account_type: String,
    pub repository_selection: String,
    pub suspended: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

fn installation_view(row: repo::github::InstallationRow) -> Installation {
    Installation {
        installation_id: row.installation_id,
        workspace_id: row.workspace_id,
        account_login: row.account_login,
        account_type: row.account_type,
        repository_selection: row.repository_selection,
        suspended: row.suspended,
        linked_at: row.linked_at,
    }
}

#[derive(Debug, Serialize)]
pub struct InstallationList {
    pub data: Vec<Installation>,
    pub install_url: String,
}

fn account(caller: &Caller) -> AppResult<&AccountPrincipal> {
    match &caller.principal {
        Principal::Account(account) => Ok(account),
        Principal::Token(_) => Err(AppError::forbidden()),
    }
}

/// `GET /v1/workspaces/{id}/github/installations`: the linked
/// installations and a URL that installs the app, with a fresh state.
pub async fn installations(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<InstallationList> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::GithubManage)?;
    let who = account(caller)?;
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let token = issue_state(state, "install", who.account_id, Some(workspace_id)).await?;
    let data = repo::github::installations(&state.db, workspace_id).await?.into_iter().map(installation_view).collect();
    let install_url = format!("{}/apps/{}/installations/new?state={token}", state.config.compute.github_url, app.slug);
    Ok(InstallationList { data, install_url })
}

#[derive(Debug, Default, Deserialize)]
pub struct LinkInstallationRequest {
    pub installation_id: Option<i64>,
    pub state: Option<String>,
}

/// `POST /v1/github/installations`: the workspace comes from the state;
/// the account must still be an admin there; GitHub must know the
/// installation as one of this app.
pub async fn link_installation(
    state: &AppState,
    caller: &Caller,
    req: LinkInstallationRequest,
) -> AppResult<Installation> {
    let who = account(caller)?;
    let installation_id =
        req.installation_id.filter(|id| *id > 0).ok_or_else(|| AppError::field("installation_id", "required"))?;
    let token = req.state.as_deref().ok_or_else(|| AppError::field("state", "required"))?;
    let workspace_id = take_state(state, token, "install", who.account_id).await?.ok_or_else(state_invalid)?;
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await.map_err(|_| state_invalid())?;
    access.require(Action::GithubManage).map_err(|_| state_invalid())?;
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let found = app_get(state, &app, &format!("/app/installations/{installation_id}"))
        .await
        .map_err(|_| AppError::field("installation_id", "not_found"))?;
    if found.get("id").and_then(Value::as_i64) != Some(installation_id)
        || found.get("app_id").and_then(Value::as_i64) != Some(app.app_id)
    {
        return Err(AppError::field("installation_id", "not_found"));
    }
    let login: String =
        found.pointer("/account/login").and_then(Value::as_str).unwrap_or_default().chars().take(100).collect();
    let account_type = if found.pointer("/account/type").and_then(Value::as_str) == Some("Organization") {
        "Organization"
    } else {
        "User"
    };
    let selection =
        if found.get("repository_selection").and_then(Value::as_str) == Some("all") { "all" } else { "selected" };
    let suspended = found.get("suspended_at").is_some_and(|v| !v.is_null());
    let row = repo::github::link_installation(
        &state.db,
        installation_id,
        workspace_id,
        &login,
        account_type,
        selection,
        suspended,
    )
    .await?
    .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "This installation is linked to another workspace."))?;
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(Some(workspace_id), "github.installation_linked")
            .meta(json!({ "installation_id": installation_id, "account_login": login })),
    )
    .await?;
    Ok(installation_view(row))
}

pub async fn unlink_installation(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    installation_id: i64,
) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::GithubManage)?;
    if !repo::github::delete_installation(&state.db, installation_id, Some(workspace_id)).await? {
        return Err(AppError::not_found());
    }
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(Some(workspace_id), "github.installation_unlinked")
            .meta(json!({ "installation_id": installation_id })),
    )
    .await?;
    Ok(())
}

/// `GET …/installations/{id}/repositories`: one page from GitHub (100 per
/// page; the cursor is the page number), filtered by `q`.
pub async fn repositories(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    installation_id: i64,
    q: Option<&str>,
    cursor: Option<&str>,
) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::GithubManage)?;
    let row = repo::github::installation(&state.db, installation_id)
        .await?
        .filter(|i| i.workspace_id == workspace_id)
        .ok_or_else(AppError::not_found)?;
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let page = cursor
        .map_or(Some(1), |c| c.parse::<u32>().ok().filter(|p| (1..=1000).contains(p)))
        .ok_or_else(|| AppError::field("cursor", "invalid_value"))?;
    if q.is_some_and(|q| q.len() > 100) {
        return Err(AppError::field("q", "too_long"));
    }
    let answer = installation_get(
        state,
        &app,
        row.installation_id,
        &format!("/installation/repositories?per_page=100&page={page}"),
    )
    .await?;
    let all = answer.get("repositories").and_then(Value::as_array).cloned().unwrap_or_default();
    let needle = q.map(str::to_lowercase);
    let data: Vec<Value> = all
        .iter()
        .filter_map(|r| {
            let name = r.get("full_name")?.as_str()?;
            if needle.as_deref().is_some_and(|n| !name.to_lowercase().contains(n)) {
                return None;
            }
            Some(json!({ "full_name": name, "private": r.get("private").and_then(Value::as_bool).unwrap_or(true),
                         "default_branch": r.get("default_branch").and_then(Value::as_str).unwrap_or("main") }))
        })
        .collect();
    let next = (all.len() == 100).then(|| (page + 1).to_string());
    Ok(json!({ "data": data, "next_cursor": next }))
}

// --------------------------------------------------------- repository link

#[derive(Debug, Serialize)]
pub struct RepositoryLink {
    pub provider: &'static str,
    pub installation_id: i64,
    pub repository: String,
    pub production_branch: String,
    pub previews: String,
    pub linked_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

fn link_view(row: LinkRow) -> RepositoryLink {
    RepositoryLink {
        provider: "github",
        installation_id: row.installation_id,
        repository: row.repository,
        production_branch: row.production_branch,
        previews: row.previews,
        linked_by: Actor::from_columns(&row.linked_by_type, row.linked_by_id, row.linked_by_name),
        linked_at: row.linked_at,
    }
}

pub async fn get_link(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<RepositoryLink> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ComputeRead, project.id)?;
    repo::github::link(&state.db, project.id).await?.map(link_view).ok_or_else(AppError::not_found)
}

#[derive(Debug, Default, Deserialize)]
pub struct LinkRepositoryRequest {
    pub installation_id: Option<i64>,
    pub repository: Option<String>,
    pub production_branch: Option<String>,
    pub previews: Option<String>,
}

/// `PUT /v1/projects/{id}/repository`: admins, humans only. The
/// installation must be the workspace's and must reach the repository.
pub async fn put_link(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: LinkRepositoryRequest,
) -> AppResult<RepositoryLink> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let mut errors = Vec::new();
    let installation_id = req.installation_id.unwrap_or(0);
    if req.installation_id.is_none() {
        errors.push(FieldError::new("installation_id", "required"));
    }
    let repository = req.repository.clone().unwrap_or_default();
    match req.repository.as_deref() {
        None => errors.push(FieldError::new("repository", "required")),
        Some(name) if !is_repository(name) => errors.push(FieldError::new("repository", "invalid_format")),
        Some(_) => {}
    }
    if req.production_branch.as_deref().is_some_and(|b| !crate::service::previews::is_branch(b)) {
        errors.push(FieldError::new("production_branch", "invalid_format"));
    }
    let previews = req.previews.as_deref().unwrap_or("pull_requests");
    if !matches!(previews, "pull_requests" | "all_branches" | "off") {
        errors.push(FieldError::new("previews", "invalid_value"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    // An installation of another workspace does not exist for this one.
    let installation = repo::github::installation(&state.db, installation_id)
        .await?
        .filter(|i| i.workspace_id == project.workspace_id)
        .ok_or_else(|| AppError::field("installation_id", "not_found"))?;
    let found = installation_get(state, &app, installation.installation_id, &format!("/repos/{repository}"))
        .await
        .map_err(|_| AppError::field("repository", "not_found"))?;
    let branch = match req.production_branch {
        Some(branch) => branch,
        None => found
            .get("default_branch")
            .and_then(Value::as_str)
            .filter(|b| crate::service::previews::is_branch(b))
            .unwrap_or("main")
            .to_owned(),
    };
    let audit = AuditCtx::from_caller(caller);
    repo::github::put_link(
        &state.db,
        &repo::github::NewLink {
            project_id: project.id,
            workspace_id: project.workspace_id,
            installation_id,
            repository: &repository,
            production_branch: &branch,
            previews,
            by: &audit.actor,
        },
    )
    .await?;
    repo::audit::insert(
        &state.db,
        &audit
            .event(Some(project.workspace_id), "repository.linked")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "repository": repository, "production_branch": branch, "previews": previews })),
    )
    .await?;
    repo::github::link(&state.db, project.id).await?.map(link_view).ok_or_else(AppError::not_found)
}

pub async fn delete_link(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    if let Some(repository) = repo::github::delete_link(&state.db, project.id).await? {
        repo::audit::insert(
            &state.db,
            &AuditCtx::from_caller(caller)
                .event(Some(project.workspace_id), "repository.unlinked")
                .resource(Resource::new("project", project.id, &project.name))
                .project(project.id)
                .meta(json!({ "repository": repository })),
        )
        .await?;
    }
    Ok(())
}

// ----------------------------------------------------------------- sources

fn is_sha(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The stored source of a `git` build asked for through the API: the
/// linked repository and a commit (a branch is resolved at GitHub now).
pub async fn git_source(
    state: &AppState,
    project_id: Uuid,
    source: &SourceInput,
    errors: &mut Vec<FieldError>,
) -> AppResult<Value> {
    let link = repo::github::link(&state.db, project_id).await?.ok_or_else(not_linked)?;
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let sha = match (source.sha.as_deref(), source.branch.as_deref()) {
        (Some(sha), _) if is_sha(sha) => sha.to_owned(),
        (Some(_), _) => {
            errors.push(FieldError::new("source.sha", "invalid_format"));
            String::new()
        }
        (None, branch) => {
            let branch = branch.unwrap_or(&link.production_branch);
            if !crate::service::previews::is_branch(branch) {
                errors.push(FieldError::new("source.branch", "invalid_format"));
                String::new()
            } else {
                let path = format!("/repos/{}/commits/{}", link.repository, urlencode(branch));
                let found = installation_get(state, &app, link.installation_id, &path)
                    .await
                    .map_err(|_| AppError::field("source.branch", "not_found"))?;
                found
                    .get("sha")
                    .and_then(Value::as_str)
                    .filter(|s| is_sha(s))
                    .map(str::to_owned)
                    .ok_or_else(|| AppError::field("source.branch", "not_found"))?
            }
        }
    };
    Ok(json!({ "type": "git", "repository": link.repository, "sha": sha, "installation_id": link.installation_id }))
}

fn urlencode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// `source` of a build spec for a git build: clone URL, commit and a token
/// for that repository only (`contents: read`, 1 h).
pub async fn clone_source(state: &AppState, source: &Value) -> AppResult<Value> {
    let app = app_record(state).await?.ok_or_else(not_configured)?;
    let repository =
        source.get("repository").and_then(Value::as_str).filter(|r| is_repository(r)).ok_or_else(not_linked)?;
    let installation_id = source.get("installation_id").and_then(Value::as_i64).ok_or_else(not_linked)?;
    let token = installation_token(state, &app, installation_id, Some(repository)).await?;
    Ok(json!({
        "type": "git",
        "clone_url": format!("{}/{repository}.git", state.config.compute.github_url),
        "sha": source.get("sha"),
        "token": token,
    }))
}

// ---------------------------------------------------------------- webhooks

/// `sha256=<hex>` of the body under the app's webhook secret, compared in
/// constant time.
fn signature_ok(secret: &str, body: &[u8], header: Option<&str>) -> bool {
    let Some(hex) = header.and_then(|h| h.strip_prefix("sha256=")) else { return false };
    let Ok(given) = HEXLOWER.decode(hex.to_ascii_lowercase().as_bytes()) else { return false };
    let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes()) else { return false };
    mac.update(body);
    mac.verify_slice(&given).is_ok()
}

/// The secret GitHub signs its deliveries with. `401` for one that is not
/// signed and while no app is registered: nothing of it has to be read then.
pub async fn webhook_secret(state: &AppState, signature: Option<&str>) -> AppResult<String> {
    if !signature.is_some_and(|given| given.starts_with("sha256=")) {
        return Err(AppError::unauthenticated());
    }
    app_record(state).await?.map(|app| app.webhook_secret).ok_or_else(AppError::unauthenticated)
}

/// `POST /webhooks/github`. `Ok(())` is `204`: for every verified
/// delivery, also ones that are ignored or were seen before.
pub async fn webhook(
    state: &AppState,
    secret: &str,
    event: Option<&str>,
    delivery: Option<&str>,
    signature: Option<&str>,
    body: &[u8],
) -> AppResult<()> {
    if !signature_ok(secret, body, signature) {
        return Err(AppError::unauthenticated());
    }
    let delivery = delivery
        .filter(|d| !d.is_empty() && d.len() <= 100)
        .ok_or_else(|| AppError::bad_request("X-GitHub-Delivery is missing."))?;
    let payload: Value = serde_json::from_slice(body).map_err(|_| AppError::bad_request("The body is not JSON."))?;
    // Replays are answered and not handled again.
    let mut conn = state.db.acquire().await?;
    let recorded = repo::github::record_delivery(&mut conn, delivery).await?;
    conn.done();
    if !recorded {
        return Ok(());
    }
    let handled = match event.unwrap_or_default() {
        "push" => on_push(state, &payload).await,
        "pull_request" => on_pull_request(state, &payload).await,
        "delete" => on_delete(state, &payload).await,
        "installation" => on_installation(state, &payload).await,
        _ => Ok(()),
    };
    // The delivery is verified and recorded: GitHub gets its 204; what went
    // wrong is ours to look at.
    if let Err(err) = handled {
        tracing::warn!(delivery, error = ?err, "handling a GitHub delivery failed");
    }
    Ok(())
}

struct Event<'a> {
    installation_id: i64,
    repository: &'a str,
}

fn event_of(payload: &Value) -> Option<Event<'_>> {
    Some(Event {
        installation_id: payload.pointer("/installation/id")?.as_i64()?,
        repository: payload.pointer("/repository/full_name")?.as_str().filter(|r| is_repository(r))?,
    })
}

fn clipped(value: Option<&Value>, max: usize) -> Option<String> {
    value.and_then(Value::as_str).map(|s| s.chars().take(max).collect())
}

/// Deploys `sha` of `branch` for one linked project: production for its
/// production branch, else the branch's preview when the link allows it.
async fn deploy(
    state: &AppState,
    link: &LinkRow,
    branch: &str,
    sha: &str,
    git: Value,
    trigger: &str,
    preview_allowed: bool,
) -> AppResult<()> {
    if !crate::compute::builds::available(state).await? {
        return Ok(());
    }
    let Some(production) = repo::compute::production_environment(&state.db, link.project_id).await? else {
        return Ok(());
    };
    let environment_id = if branch == link.production_branch {
        production.id
    } else if preview_allowed {
        let production =
            repo::environments::get_ref(&state.db, production.id).await?.ok_or_else(AppError::not_found)?;
        crate::service::previews::find_or_create(state, &AuditCtx::system(), &production, branch).await?
    } else {
        return Ok(());
    };
    let stored =
        json!({ "type": "git", "repository": link.repository, "sha": sha, "installation_id": link.installation_id });
    crate::service::deployments::deploy_git(state, environment_id, stored, git, trigger).await?;
    Ok(())
}

async fn on_push(state: &AppState, payload: &Value) -> AppResult<()> {
    let Some(event) = event_of(payload) else { return Ok(()) };
    let Some(branch) = payload.get("ref").and_then(Value::as_str).and_then(|r| r.strip_prefix("refs/heads/")) else {
        return Ok(());
    };
    if !crate::service::previews::is_branch(branch) {
        return Ok(());
    }
    let sha = payload.get("after").and_then(Value::as_str).unwrap_or_default();
    let links = repo::github::links_of_repository(&state.db, event.installation_id, event.repository).await?;
    for link in &links {
        // A deleted branch pushes zeros.
        if payload.get("deleted").and_then(Value::as_bool) == Some(true)
            || !is_sha(sha)
            || sha.bytes().all(|b| b == b'0')
        {
            crate::service::previews::remove_for_branch(state, &AuditCtx::system(), link.project_id, branch).await?;
            continue;
        }
        let git = json!({
            "repository": link.repository, "sha": sha, "branch": branch,
            "message": clipped(payload.pointer("/head_commit/message"), 500),
            "author": clipped(payload.pointer("/pusher/name"), 100), "pull_request": null,
        });
        deploy(state, link, branch, sha, git, "github_push", link.previews == "all_branches").await?;
    }
    Ok(())
}

async fn on_pull_request(state: &AppState, payload: &Value) -> AppResult<()> {
    let Some(event) = event_of(payload) else { return Ok(()) };
    let action = payload.get("action").and_then(Value::as_str).unwrap_or_default();
    let Some(branch) = payload
        .pointer("/pull_request/head/ref")
        .and_then(Value::as_str)
        .filter(|b| crate::service::previews::is_branch(b))
    else {
        return Ok(());
    };
    // Code of a fork is not built with this project's builder and cache.
    if payload
        .pointer("/pull_request/head/repo/full_name")
        .and_then(Value::as_str)
        .is_none_or(|r| !r.eq_ignore_ascii_case(event.repository))
    {
        return Ok(());
    }
    let links = repo::github::links_of_repository(&state.db, event.installation_id, event.repository).await?;
    for link in &links {
        match action {
            "closed" => {
                crate::service::previews::remove_for_branch(state, &AuditCtx::system(), link.project_id, branch)
                    .await?;
            }
            "opened" | "reopened" | "synchronize"
                if link.previews == "pull_requests" && branch != link.production_branch =>
            {
                let Some(sha) = payload.pointer("/pull_request/head/sha").and_then(Value::as_str).filter(|s| is_sha(s))
                else {
                    continue;
                };
                let git = json!({
                    "repository": link.repository, "sha": sha, "branch": branch,
                    "message": clipped(payload.pointer("/pull_request/title"), 500),
                    "author": clipped(payload.pointer("/sender/login"), 100),
                    "pull_request": payload.pointer("/pull_request/number").and_then(Value::as_i64),
                });
                deploy(state, link, branch, sha, git, "github_pull_request", true).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn on_delete(state: &AppState, payload: &Value) -> AppResult<()> {
    let Some(event) = event_of(payload) else { return Ok(()) };
    if payload.get("ref_type").and_then(Value::as_str) != Some("branch") {
        return Ok(());
    }
    let Some(branch) = payload.get("ref").and_then(Value::as_str) else { return Ok(()) };
    for link in repo::github::links_of_repository(&state.db, event.installation_id, event.repository).await? {
        crate::service::previews::remove_for_branch(state, &AuditCtx::system(), link.project_id, branch).await?;
    }
    Ok(())
}

async fn on_installation(state: &AppState, payload: &Value) -> AppResult<()> {
    let Some(id) = payload.pointer("/installation/id").and_then(Value::as_i64) else { return Ok(()) };
    match payload.get("action").and_then(Value::as_str) {
        Some("deleted") => {
            repo::github::delete_installation(&state.db, id, None).await?;
        }
        Some("suspend") => repo::github::set_suspended(&state.db, id, true).await?,
        Some("unsuspend") => repo::github::set_suspended(&state.db, id, false).await?,
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signatures() {
        let body = br#"{"zen":"Keep it logically awesome."}"#;
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(b"s3cret").unwrap_or_else(|e| panic!("{e}"));
        mac.update(body);
        let good = format!("sha256={}", HEXLOWER.encode(&mac.finalize().into_bytes()));
        assert!(signature_ok("s3cret", body, Some(&good)));
        assert!(signature_ok("s3cret", body, Some(&good.to_uppercase().replace("SHA256=", "sha256="))));
        assert!(!signature_ok("other", body, Some(&good)));
        assert!(!signature_ok("s3cret", b"{}", Some(&good)));
        for bad in
            [None, Some(""), Some("sha256="), Some("sha1=abcd"), Some("sha256=zz"), Some(&good[..good.len() - 2])]
        {
            assert!(!signature_ok("s3cret", body, bad), "{bad:?}");
        }
    }

    #[test]
    fn names_and_escaping() {
        for ok in ["oxarium/template-next", "a/b", "A_b.c/D-e.f"] {
            assert!(is_repository(ok), "{ok}");
        }
        for bad in ["", "a", "a/", "/b", "a/b/c", "a/..", "a b/c", "a/b?x", "../x"] {
            assert!(!is_repository(bad), "{bad}");
        }
        assert_eq!(escape(r#"{"a":"<b>&'"}"#), "{&quot;a&quot;:&quot;&lt;b&gt;&amp;&#39;&quot;}");
        assert!(is_sha(&"0a".repeat(20)) && !is_sha("xyz") && !is_sha(&"0A".repeat(20)));
    }
}
