//! A repository by its address (compute.md "Any other Git"): the project's link to it, and the messages about pushes
//! that become deployments.
//!
//! The control plane never speaks to the address that somebody has typed: a build does, in its own instance. What
//! opens a private repository is sealed, bound to its link, and leaves only in the spec of a build.

use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::builds;
use crate::compute::model::SourceInput;
use crate::crypto::{self, Aad, Sealed};
use crate::domain::Actor;
use crate::error::{AppError, AppResult, FieldError};
use crate::git::address::{Address, Auth};
use crate::git::key::{self, Pair};
use crate::git::push::{self, Body, Change, Event, Proof, is_sha};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::git::{LinkRow, NewLink};
use crate::repo::{self, projects::ProjectRow};
use crate::service::previews::{self, is_branch};
use crate::service::projects::project_access;
use crate::service::repository::{Asked, LinkRepositoryRequest, RepositoryLink, RepositoryLinked, not_linked, noted};
use crate::service::{AuditCtx, deployments};
use crate::state::AppState;

pub const WEBHOOK_BODY_MAX: usize = 1 << 20;
/// Deployments that the pushes to one link may start: ten at once, then ten a minute.
pub const AT_ONCE: u32 = 10;
pub const ONE_MORE: Duration = Duration::from_secs(6);
const USERNAME: &str = "git";
const USERNAME_MAX: usize = 200;
const TOKEN_MAX: usize = 1000;
/// `git.repository` of a deployment.
const NAME_MAX: usize = 200;
const TRIGGER: &str = "git_push";
/// Among the branches that wait: production's, whose name may not be known yet.
const PRODUCTION: &str = "";

const KEY: &str = "key";
const TOKEN: &str = "token";
const WEBHOOK: &str = "webhook";

// ------------------------------------------------------------------- the link

#[derive(Debug, Serialize)]
pub struct ByAddress {
    pub url: String,
    pub auth: String,
    pub username: Option<String>,
    pub public_key: Option<String>,
    pub host_key: Option<HostKey>,
    pub webhook: Webhook,
}

#[derive(Debug, Serialize)]
pub struct HostKey {
    #[serde(rename = "type")]
    pub kind: String,
    pub fingerprint: String,
    /// `false`: it came with the release.
    pub learned: bool,
}

#[derive(Debug, Serialize)]
pub struct Webhook {
    pub url: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_at: Option<OffsetDateTime>,
    pub last_result: Option<String>,
}

/// The `acme/shop` of an address.
pub fn shown(url: &str) -> String {
    let name = Address::parse(url).map_or_else(|_| url.to_owned(), |address| address.name().to_owned());
    name.chars().take(NAME_MAX).collect()
}

fn webhook_url(state: &AppState, id: Uuid) -> String {
    let config = &state.config;
    let base = config.compute.public_api_url.as_deref().unwrap_or(&config.public_dashboard_url);
    format!("{}/webhooks/git/{id}", base.trim_end_matches('/'))
}

/// The key of a link's server, and whether it was learned. `None`: nobody knows it yet, or HTTPS needs none.
fn host_key(row: &LinkRow) -> Option<(&str, bool)> {
    let address = Address::parse(&row.url).ok().filter(Address::is_ssh)?;
    key::known(address.host()).map(|key| (key, false)).or_else(|| Some((row.host_key.as_deref()?, true)))
}

pub fn link_view(state: &AppState, row: LinkRow) -> RepositoryLink {
    let host_key = host_key(&row).and_then(|(key, learned)| {
        let kind = key.split(' ').next()?.to_owned();
        Some(HostKey { kind, fingerprint: key::fingerprint(key)?, learned })
    });
    RepositoryLink {
        provider: "git",
        installation_id: None,
        repository: shown(&row.url),
        production_branch: row.production_branch,
        previews: row.previews,
        git: Some(ByAddress {
            url: row.url,
            auth: row.auth,
            username: row.username,
            public_key: row.public_key,
            host_key,
            webhook: Webhook {
                url: webhook_url(state, row.id),
                last_at: row.webhook_last_at,
                last_result: row.webhook_result,
            },
        }),
        linked_by: Actor::from_columns(&row.linked_by_type, row.linked_by_id, row.linked_by_name),
        linked_at: row.linked_at,
    }
}

/// What a request asks for, once every field of it is right.
struct Wanted {
    address: Address,
    auth: Auth,
    username: Option<String>,
    token: Option<String>,
    production_branch: Option<String>,
    previews: &'static str,
}

impl Wanted {
    fn read(req: LinkRepositoryRequest) -> Result<Self, Vec<FieldError>> {
        let mut errors = Vec::new();
        let mut wrong = |field: &str, code| errors.push(FieldError::new(field, code));
        let mut address =
            Address::parse(req.url.as_deref().unwrap_or_default()).map_err(|code| wrong("url", code)).ok();
        let ssh = address.as_ref().is_some_and(Address::is_ssh);
        let auth = match req.auth.as_deref().map(Auth::parse) {
            None => Some(if ssh { Auth::Key } else { Auth::None }),
            Some(named) => named.filter(|auth| !ssh || *auth == Auth::Key),
        };
        if auth.is_none() {
            wrong("auth", "invalid_value");
        }
        if auth == Some(Auth::Key) {
            address = address.and_then(|address| address.over_ssh().map_err(|code| wrong("url", code)).ok());
        }
        let mut text = |field: &str, value: Option<String>, max: usize| {
            let value = value.filter(|_| auth.is_some())?.trim().to_owned();
            let code = if auth != Some(Auth::Token) {
                "invalid_value"
            } else if value.is_empty() {
                "required"
            } else if value.chars().count() > max {
                "too_long"
            } else if value.chars().any(char::is_control) || (field == "username" && value.contains(':')) {
                "invalid_format"
            } else {
                return Some(value);
            };
            wrong(field, code);
            None
        };
        let username = text("username", req.username, USERNAME_MAX);
        let token = text("token", req.token, TOKEN_MAX);
        if req.production_branch.as_deref().is_some_and(|branch| !is_branch(branch)) {
            wrong("production_branch", "invalid_format");
        }
        let previews = match req.previews.as_deref() {
            None | Some("off") => "off",
            Some("all_branches") => "all_branches",
            Some(_) => {
                wrong("previews", "invalid_value");
                "off"
            }
        };
        match (address, auth) {
            (Some(address), Some(auth)) if errors.is_empty() => {
                Ok(Self { address, auth, username, token, production_branch: req.production_branch, previews })
            }
            _ => Err(errors),
        }
    }
}

/// Links the project to the repository at an address. The same repository again keeps what its owner has set up over
/// there: the key, and the address and the secret of the webhook. Another one gets new ones.
pub async fn link(
    state: &AppState,
    audit: &AuditCtx,
    project: &ProjectRow,
    req: LinkRepositoryRequest,
) -> AppResult<RepositoryLinked> {
    let wanted = Wanted::read(req).map_err(AppError::validation)?;
    builds::ensure_from_git(state).await?;
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let before = repo::git::of_project(&mut *tx, project.id).await?.and_then(|row| {
        let address = Address::parse(&row.url).ok()?;
        address.same_repository(&wanted.address).then(|| (address.same_server(&wanted.address), row))
    });
    let (same_server, before) = before.map_or((false, None), |(same, row)| (same, Some(row)));
    let id = before.as_ref().map_or_else(Uuid::now_v7, |row| row.id);
    let kept = |auth: Auth| {
        let row = before.as_ref().filter(|row| row.auth == auth.as_str())?;
        Some((row, Sealed { key_id: row.secret_key_id.clone()?, blob: row.secret_sealed.clone()? }))
    };
    let seal = |name: &str, secret: &[u8]| state.keyring.seal(secret, Aad::GitLink { link_id: id, name });
    let (mut username, mut public_key) = (None, None);
    let secret = match wanted.auth {
        Auth::None => None,
        Auth::Key => Some(match kept(Auth::Key) {
            Some((row, sealed)) => {
                public_key = row.public_key.clone();
                sealed
            }
            None => {
                let pair = Pair::new()?;
                public_key = Some(pair.public_line(&format!("oxarium-{}", project.slug)));
                seal(KEY, pair.seed())?
            }
        }),
        Auth::Token => {
            // It was given for this server: no other one gets to see it.
            let stored = kept(Auth::Token).filter(|_| same_server && wanted.token.is_none());
            let known = stored.as_ref().and_then(|(row, _)| row.username.clone());
            username = wanted.username.or(known).or_else(|| Some(USERNAME.to_owned()));
            Some(match (wanted.token, stored) {
                (Some(token), _) => seal(TOKEN, token.as_bytes())?,
                (None, Some((_, sealed))) => sealed,
                (None, None) => return Err(AppError::field("token", "required")),
            })
        }
    };
    let (webhook, webhook_secret) = match &before {
        Some(row) => (Sealed { key_id: row.webhook_key_id.clone(), blob: row.webhook_sealed.clone() }, None),
        None => {
            let secret = crypto::new_git_webhook_secret()?;
            (seal(WEBHOOK, secret.as_bytes())?, Some(secret))
        }
    };
    let known_branch = before.as_ref().and_then(|row| row.production_branch.clone());
    let url = wanted.address.to_string();
    let new = NewLink {
        id,
        project_id: project.id,
        workspace_id: project.workspace_id,
        url: &url,
        auth: wanted.auth.as_str(),
        username: username.as_deref(),
        secret: secret.as_ref(),
        public_key: public_key.as_deref(),
        host_key: before.as_ref().filter(|_| same_server).and_then(|row| row.host_key.as_deref()),
        production_branch: wanted.production_branch.as_deref().or(known_branch.as_deref()),
        previews: wanted.previews,
        webhook: &webhook,
        by: &audit.actor,
    };
    repo::github::delete_link(&mut *tx, project.id).await?;
    repo::git::put(&mut *tx, &new).await?;
    if before.is_none() {
        repo::apps::drop_unused_compose(&mut *tx, project.id).await?;
    }
    let meta = json!({
        "provider": "git", "repository": shown(&url), "url": url, "auth": new.auth,
        "production_branch": new.production_branch, "previews": new.previews,
    });
    noted(&mut tx, audit, project, "repository.linked", meta).await?;
    let row = repo::git::of_project(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    tx.commit().await?;
    Ok(RepositoryLinked { link: link_view(state, row), webhook_secret })
}

#[derive(Serialize)]
pub struct WebhookSecret {
    pub url: String,
    pub secret: String,
}

/// `POST /v1/projects/{id}/repository/webhook-secret`: the old one ends with it.
pub async fn new_webhook_secret(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<WebhookSecret> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let mut tx = state.db.begin().await?;
    let link = repo::git::of_project(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let secret = crypto::new_git_webhook_secret()?;
    let sealed = state.keyring.seal(secret.as_bytes(), Aad::GitLink { link_id: link.id, name: WEBHOOK })?;
    if !repo::git::set_webhook_secret(&mut *tx, link.id, &sealed).await? {
        return Err(AppError::not_found());
    }
    let meta = json!({ "repository": shown(&link.url) });
    noted(&mut tx, &AuditCtx::from_caller(caller), &project, "repository.webhook_secret_made", meta).await?;
    tx.commit().await?;
    Ok(WebhookSecret { url: webhook_url(state, link.id), secret })
}

/// `DELETE /v1/projects/{id}/repository/host-key`: the next build learns the key that the server has now.
pub async fn forget_host_key(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let mut tx = state.db.begin().await?;
    let link = repo::git::of_project(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    if repo::git::forget_host_key(&mut *tx, link.id).await? {
        let fingerprint = link.host_key.as_deref().and_then(key::fingerprint);
        let meta = json!({ "repository": shown(&link.url), "fingerprint": fingerprint });
        noted(&mut tx, &AuditCtx::from_caller(caller), &project, "repository.host_key_forgotten", meta).await?;
        tx.commit().await?;
    }
    Ok(())
}

// ------------------------------------------------------------------- builds

/// What is kept of a build: which link it is of, and the commit or the branch to take.
fn stored(link: &LinkRow, what: Value) -> Value {
    let mut stored = json!({ "type": "git", "link": link.id, "url": link.url });
    if let (Some(stored), Value::Object(what)) = (stored.as_object_mut(), what) {
        stored.extend(what);
    }
    stored
}

/// Of the source of a build as it is stored. `None`: it is not from a link by address.
pub fn link_of(stored: &Value) -> Option<Uuid> {
    stored.get("link")?.as_str()?.parse().ok()
}

/// `git` of a deployment, until the builder says what it took.
fn told(link: &LinkRow, change: &Change) -> Value {
    json!({
        "repository": shown(&link.url), "sha": change.sha, "branch": change.branch, "message": change.message,
        "author": change.author, "pull_request": null,
    })
}

/// A build asked for through the API: of a commit, of the head of a branch, or of production's.
pub fn source(link: &LinkRow, source: &SourceInput, errors: &mut Vec<FieldError>) -> Asked {
    let (sha, branch) = (source.sha.clone(), source.branch.clone());
    if sha.as_deref().is_some_and(|sha| !is_sha(sha)) {
        errors.push(FieldError::new("source.sha", "invalid_format"));
    }
    if branch.as_deref().is_some_and(|branch| !is_branch(branch)) {
        errors.push(FieldError::new("source.branch", "invalid_format"));
    }
    let branch = branch.or_else(|| link.production_branch.clone().filter(|_| sha.is_none()));
    let stored = stored(link, json!({ "sha": sha, "branch": branch }));
    Asked { stored, shown: Some(told(link, &Change { branch, sha, ..Change::default() })) }
}

/// `source` of a build's spec: the address, which commit, and what opens the repository until the builder has it.
pub async fn clone_source(state: &AppState, link: Uuid, stored: &Value, fetched: bool) -> AppResult<Value> {
    let mut source = json!({ "type": "git", "clone_url": stored.get("url") });
    for name in ["sha", "branch", "expected"] {
        if let Some(value) = stored.get(name).filter(|value| !value.is_null()) {
            source[name] = value.clone();
        }
    }
    // The build goes on with what it has, also when its link is gone.
    if fetched {
        return Ok(source);
    }
    let link = repo::git::get(&state.db, link).await?.ok_or_else(not_linked)?;
    source["clone_url"] = json!(link.url);
    let open = |name: &str| {
        let (Some(key_id), Some(sealed)) = (&link.secret_key_id, &link.secret_sealed) else {
            return Err(AppError::internal("a link without its secret"));
        };
        state.keyring.open(key_id, sealed, Aad::GitLink { link_id: link.id, name })
    };
    match Auth::parse(&link.auth) {
        Some(Auth::Key) => {
            let seed: [u8; 32] = open(KEY)?.try_into().map_err(|_| AppError::internal("a key of the wrong length"))?;
            let host_keys = host_key(&link).map(|(key, _)| [key]);
            source["ssh"] = json!({ "private_key": Pair::of(seed)?.private_file(), "host_keys": host_keys });
        }
        Some(Auth::Token) => {
            source["username"] = json!(link.username);
            source["token"] = json!(String::from_utf8(open(TOKEN)?).map_err(AppError::internal)?);
        }
        Some(Auth::None) => {}
        None => return Err(AppError::internal("a link with an unknown auth")),
    }
    Ok(source)
}

// ------------------------------------------------------------------- pushes

/// Something has come to `/webhooks/git/{link_id}`.
pub struct Message {
    pub proof: Option<Proof>,
    pub event: Option<Event>,
    /// Its type says that it is a form.
    pub is_form: bool,
}

/// The link that a message is for, with the secret that proves it.
pub struct Listening {
    link: LinkRow,
    secret: String,
}

fn no_proof() -> AppError {
    AppError::unauthenticated().with_detail("The secret of this webhook is missing or wrong.")
}

/// Whom a message is for, before its body is read. What can be refused without the body is.
pub async fn listening(state: &AppState, link_id: Uuid, message: &Message) -> AppResult<Listening> {
    let proof = message.proof.as_ref().ok_or_else(no_proof)?;
    let link = repo::git::get(&state.db, link_id).await?.ok_or_else(AppError::not_found)?;
    let aad = Aad::GitLink { link_id: link.id, name: WEBHOOK };
    let secret = state.keyring.open(&link.webhook_key_id, &link.webhook_sealed, aad)?;
    let secret = String::from_utf8(secret).map_err(AppError::internal)?;
    if proof.told(&secret) == Some(false) {
        return Err(no_proof());
    }
    Ok(Listening { link, secret })
}

/// What a message has started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Started {
    Nothing,
    Deployment(Uuid),
    /// There were too many: its turn comes within a minute.
    Later,
}

/// `POST /webhooks/git/{link_id}`. A proven message is never answered with an error of ours: its host would turn the
/// address off after some of them.
pub async fn webhook(state: &AppState, to: Listening, message: &Message, body: &[u8]) -> AppResult<Started> {
    let Listening { link, secret } = to;
    let body = Body::read(body, message.is_form);
    if !message.proof.as_ref().is_some_and(|proof| proof.holds(&secret, &body)) {
        return Err(no_proof());
    }
    let mut started = Started::Nothing;
    for change in push::changes(message.event, &body).map_err(AppError::bad_request)? {
        match moved(state, &link, change).await {
            Ok(now) => {
                if started == Started::Nothing {
                    started = now;
                }
            }
            Err(err) => tracing::warn!(link_id = %link.id, error = ?err, "handling a push failed"),
        }
    }
    let result = if started == Started::Nothing { "ignored" } else { "deployed" };
    repo::git::heard(&state.db, link.id, result).await?;
    Ok(started)
}

/// A branch has a new head, or is gone.
async fn moved(state: &AppState, link: &LinkRow, change: Change) -> AppResult<Started> {
    let audit = AuditCtx::system();
    let production = link.production_branch.as_deref().or(change.default_branch.as_deref());
    // A message without a branch is about production, whose branch nobody may know before the first build.
    let of_production = change.branch.is_none() || change.branch.as_deref() == production;
    let branch = change.branch.as_deref().or(production).map(str::to_owned);
    if change.gone {
        if let Some(branch) = &branch {
            previews::remove_for_branch(state, &audit, link.project_id, branch).await?;
        }
        return Ok(Started::Nothing);
    }
    if !(of_production || link.previews == "all_branches") || builds::offer(state).await?.git.is_err() {
        return Ok(Started::Nothing);
    }
    let Some(production) = repo::compute::production_environment(&state.db, link.project_id).await? else {
        return Ok(Started::Nothing);
    };
    // Such a project has no previews.
    if !of_production && repo::apps::compose_file_of(&state.db, link.project_id).await?.is_some() {
        return Ok(Started::Nothing);
    }
    let (there, preview) = match &branch {
        Some(branch) if !of_production => {
            (repo::previews::of_branch(&state.db, link.project_id, branch).await?, Some(branch))
        }
        _ => (Some(production.id), None),
    };
    if let (Some(environment), Some(sha)) = (there, &change.sha)
        && repo::git::newest_commit(&state.db, environment).await?.as_ref() == Some(sha)
    {
        return Ok(Started::Nothing);
    }
    if state.limits.git_push_link.check(&link.id).is_err() {
        let waits = branch.as_deref().filter(|_| !of_production).unwrap_or(PRODUCTION);
        repo::git::wait(&state.db, link.id, waits).await?;
        return Ok(Started::Later);
    }
    let environment = match (there, preview) {
        (None, Some(branch)) => {
            let production =
                repo::environments::get_ref(&state.db, production.id).await?.ok_or_else(AppError::not_found)?;
            previews::find_or_create(state, &audit, &production, branch).await?
        }
        _ => there.unwrap_or(production.id),
    };
    let change = Change { branch, ..change };
    // The builder takes the head of the branch. `expected` lets it wait for a host that is slower than its messages.
    let stored = stored(link, json!({ "branch": change.branch, "expected": change.sha }));
    deployments::deploy_git(state, environment, stored, told(link, &change), TRIGGER).await.map(Started::Deployment)
}

/// Deploys the branches that were pushed faster than their link may deploy (the minute job calls this).
pub async fn catch_up(state: &AppState) -> AppResult<()> {
    let each = i32::try_from(AT_ONCE).unwrap_or(i32::MAX);
    for (id, branches) in repo::git::take_waiting(&state.db, each).await? {
        let Some(link) = repo::git::get(&state.db, id).await? else { continue };
        for branch in branches {
            let change = Change { branch: Some(branch).filter(|branch| branch != PRODUCTION), ..Change::default() };
            if let Err(err) = moved(state, &link, change).await {
                tracing::warn!(link_id = %link.id, error = ?err, "deploying a push that waited failed");
            }
        }
    }
    Ok(())
}

/// The first build of a link has read the repository, or a later one its server's key again. `false`: nothing new.
pub async fn learned(
    conn: &mut sqlx::PgConnection,
    link: Uuid,
    host_key: Option<&str>,
    default_branch: Option<&str>,
) -> AppResult<bool> {
    let host_key = host_key.and_then(key::host_key);
    Ok(repo::git::learned(conn, link, host_key.as_deref(), default_branch).await?)
}
