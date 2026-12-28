//! Add-ons: Redis, MySQL and whatever else the catalogue has for a project beside its own services (contract
//! addons.md). Inside, each one is an app of a hidden project ([`crate::repo::addons`]), and its containers, disks and
//! deployments are made by the code of [`super::apps`]. Here is what is different about it: where it belongs, what it
//! is called there, what it gives, and who may change it.
//!
//! Locks: the environment that it is added to, then that one's project, then the environment that it is inside. What
//! writes variables of the first takes no lock of the last afterwards.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use oxa_compose::{Kind, Plan, Question, service_name};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::apps::catalogue::{self, Catalogue};
use crate::apps::images::Images;
use crate::apps::source::{Draft, Source, Values, names_of};
use crate::apps::views::{self, AppCheck, AppQuestion, NewerRevision, Space};
use crate::compute::config::{ServiceConfig, is_service_name};
use crate::compute::model::{MAX_KEYS, SummaryDeployment, keys, values};
use crate::compute::needs::{Names, Wants};
use crate::compute::spec;
use crate::crypto::{Aad, Sealed, new_project_ref};
use crate::domain::{Actor, AddonPreviews, ApprovalAction, EnvironmentKind};
use crate::effects::Effects;
use crate::error::{AppError, AppFinding, AppResult, ErrorCode, FieldError};
use crate::fleet::{JOINS_SINCE, agent_knows};
use crate::models::Approval;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::{Caller, Principal};
use crate::repo;
use crate::repo::addons::{AddonRow, MAX, NewAddon};
use crate::repo::approvals::{ComputeTarget, Locked, NewApproval};
use crate::repo::audit::Resource;
use crate::repo::compute::EnvRow;
use crate::service::addon_names::{self, Given, Naming};
use crate::service::addon_variables::{self, Keys};
use crate::service::apps::{
    Disks, Examined, Known, Origin, Said, Wanted, code_of, deploy, ensure_on, examine, invalid, known_in, said, space,
    variables_of,
};
use crate::service::compute::{compute_access, on_owner_deleting, summary_of};
use crate::service::deployments::call_off;
use crate::service::project_app::{Version, newer, versions, volumes};
use crate::service::variables::Outcome;
use crate::service::workspaces::ConfirmNameRequest;
use crate::service::{AuditCtx, app_databases};
use crate::state::AppState;

/// In one pass. The next one has the others.
const PURGED_AT_ONCE: i64 = 20;

/// What somebody wants to add. No `Debug`: an answer can be a password.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct AddRequest {
    pub slug: Option<String>,
    pub name: Option<String>,
    #[serde(deserialize_with = "values")]
    pub values: Option<BTreeMap<String, String>>,
    /// The names that somebody wants for its variables, by those in the catalogue.
    #[serde(deserialize_with = "keys")]
    pub variables: Option<Keys>,
    /// The names that the project has for parts of its address. Without it: those that its code has, as the newest
    /// deployment says.
    #[serde(deserialize_with = "keys")]
    pub names: Option<Names>,
    pub previews: Option<String>,
}

/// What somebody wants to have changed. No `Debug` either.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ChangeRequest {
    #[serde(deserialize_with = "values")]
    pub values: Option<BTreeMap<String, String>>,
    #[serde(deserialize_with = "keys")]
    pub variables: Option<Keys>,
    /// All that the project has from now on, in place of what it had.
    #[serde(deserialize_with = "keys")]
    pub names: Option<Names>,
    pub previews: Option<String>,
}

fn wished(variables: Option<Keys>, names: Option<&Names>, errors: &mut Vec<FieldError>) -> Keys {
    let variables = variables.unwrap_or_default();
    for (field, wished) in [("variables", Some(&variables)), ("names", names)] {
        if wished.is_some_and(|wished| wished.len() > MAX_KEYS) {
            errors.push(FieldError::new(field, "too_many"));
        }
    }
    variables
}

fn previews(word: Option<&str>, errors: &mut Vec<FieldError>) -> Option<AddonPreviews> {
    let read = AddonPreviews::parse(word?);
    if read.is_none() {
        errors.push(FieldError::new("previews", "invalid_value"));
    }
    read
}

// ------------------------------------------------------------------ who may do what

/// An add-on, and what the caller may do in the project that it was added to (404 if either is invisible).
pub(super) async fn addon_access(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<(AddonRow, Access)> {
    let addon = repo::addons::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, addon.workspace_id).await?;
    access.ensure_project_visible(addon.project_id)?;
    Ok((addon, access))
}

/// Whether the caller may add one to an environment of this kind, or change it there. `true`: what an API token wants
/// in production waits until a person has said yes.
fn may_write(caller: &Caller, access: &Access, kind: EnvironmentKind, project_id: Uuid) -> AppResult<bool> {
    let production = kind == EnvironmentKind::Production;
    let held = production && caller.principal.is_token();
    let action = if production && !held { Action::AddonWriteProduction } else { Action::AddonWrite };
    access.require_in_project(action, project_id)?;
    Ok(held)
}

/// Whether the project's services would find it by its name: only a newer agent lets them into its network.
async fn ensure_found(state: &AppState) -> AppResult<()> {
    let agents = repo::app_databases::agents(&state.db).await?;
    // Without a server a deployment waits for one and says so.
    if agents.is_empty() || agents.iter().any(|(_, version)| agent_knows(version.as_deref(), JOINS_SINCE)) {
        return Ok(());
    }
    let (major, minor, _) = JOINS_SINCE;
    let detail = format!(
        "The agent on this server is older than {major}.{minor}.0, and the services of the project would not find what \
         is added. Upgrade Oxarium, then try again."
    );
    Err(AppError::conflict(ErrorCode::AgentOutdated, detail))
}

/// Whether somebody can add one more to an environment. Only who holds its lock knows for sure.
async fn ensure_room(conn: &mut PgConnection, env: &EnvRow) -> AppResult<()> {
    if env.kind != EnvironmentKind::Production {
        return Err(not_in_preview("A preview gets what production has. Add it to production."));
    }
    ensure_one_more(conn, env.project_id, env.id).await
}

/// Whether the environment can have one more, a new one or one that comes back.
async fn ensure_one_more(conn: &mut PgConnection, project_id: Uuid, environment_id: Uuid) -> AppResult<()> {
    if repo::apps::app(&mut *conn, project_id).await?.is_some() {
        let detail = "This project is an app itself, and its file says what belongs to it. Nothing can be added.";
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    if let Some(file) = repo::apps::compose_file_of(&mut *conn, project_id).await? {
        let detail = format!("`{file}` in the project's repository says what belongs to it. Add it there.");
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    if repo::addons::count(&mut *conn, environment_id).await? >= MAX {
        let detail = format!("An environment can have {MAX} add-ons. Remove one first.");
        return Err(AppError::conflict(ErrorCode::AddonLimitReached, detail));
    }
    Ok(())
}

fn not_in_preview(detail: &str) -> AppError {
    AppError::conflict(ErrorCode::NotInPreview, detail)
}

pub(super) fn ensure_there(removed_at: Option<OffsetDateTime>) -> AppResult<()> {
    match removed_at {
        Some(_) => Err(AppError::conflict(ErrorCode::Conflict, "It was removed. Bring it back first.")),
        None => Ok(()),
    }
}

// ------------------------------------------------------------------ one that is to be added

/// An app of the catalogue that is to be added.
struct New {
    app: Examined,
    /// What somebody wants it to be called, and its variables.
    name: Option<String>,
    wished: Keys,
    /// Of a preview's: what its variables are called in production.
    had: Keys,
    /// The names that the project has beside these.
    naming: Naming,
    previews: AddonPreviews,
}

/// What it is called there.
struct Called {
    name: String,
    keys: Keys,
    names: Names,
    /// One of its names has somebody else, and no other name of its own would help.
    clash: Option<String>,
}

fn name_taken(clash: &str) -> AppError {
    AppError::conflict(ErrorCode::NameTaken, format!("Another service here is called `{clash}` already."))
}

/// What the services of others are called there, in lower case. `but`: an add-on that asks for itself.
async fn in_use(
    conn: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
    but: Option<Uuid>,
) -> AppResult<HashSet<String>> {
    let names = repo::addons::names_in_use(&mut *conn, project_id, environment_id, but).await?;
    Ok(names.iter().map(|name| name.to_ascii_lowercase()).collect())
}

/// The first of its names that somebody else has.
fn clash_of(plan: &Plan, in_use: &HashSet<String>) -> Option<String> {
    let mut names = plan.services.iter().flat_map(|service| &service.names);
    names.find(|name| in_use.contains(&name.to_ascii_lowercase())).cloned()
}

/// Plans it as one that is called `name`, and looks for a clash.
fn plan_as(app: &mut Examined, name: &str, in_use: &HashSet<String>) -> AppResult<Option<String>> {
    app.draft.addon = Some(name.to_owned());
    app.plan = app.draft.plan().map_err(invalid)?;
    Ok(clash_of(&app.plan, in_use))
}

/// Plans it with the first name after `base` that is free, `redis` or `redis-2`. What it says besides: a name of its
/// file has somebody else, and that one stays the same whatever it is called.
fn first_free(app: &mut Examined, base: &str, in_use: &HashSet<String>) -> AppResult<(String, Option<String>)> {
    let mut number = 1;
    loop {
        let name = service_name(base, number);
        number += 1;
        if in_use.contains(&name) {
            continue;
        }
        let clash = plan_as(app, &name, in_use)?;
        if clash.as_ref().is_none_or(|clash| !clash.starts_with(&name)) {
            return Ok((name, clash));
        }
    }
}

/// Reads what somebody wants, and looks at the app as an install does.
async fn look(state: &AppState, caller: &Caller, env: &EnvRow, req: AddRequest) -> AppResult<New> {
    let mut conn = state.db.acquire().await?;
    ensure_room(&mut conn, env).await?;
    conn.done();
    let mut errors = Vec::new();
    let said = said(req.values, None, &mut errors);
    let wished = wished(req.variables, req.names.as_ref(), &mut errors);
    let previews = previews(req.previews.as_deref(), &mut errors).unwrap_or(AddonPreviews::Own);
    if req.name.as_deref().is_some_and(|name| !is_service_name(name)) {
        errors.push(FieldError::new("name", "invalid_format"));
    }
    let entry = match req.slug.as_deref() {
        Some(slug) => catalogue::get(state, slug).await?,
        None => None,
    };
    match (&entry, &req.slug) {
        (Some(entry), _) if entry.gives.is_empty() => errors.push(FieldError::new("slug", "not_allowed")),
        (Some(_), _) => {}
        (None, Some(_)) => errors.push(FieldError::new("slug", "not_found")),
        (None, None) => errors.push(FieldError::new("slug", "required")),
    }
    let Some(entry) = entry.filter(|_| errors.is_empty()) else { return Err(AppError::validation(errors)) };
    let known = named(req.name.as_deref(), &entry.slug);
    let app = examine(state, Some(caller.principal.person()), Origin::of_catalogue(&entry), known, said).await?;
    let naming = req.names.map_or(Naming::OfTheCode, Naming::Said);
    Ok(New { app, name: req.name, wished, had: Keys::new(), naming, previews })
}

/// What is known of one that is not there yet: a name to begin with.
fn named(name: Option<&str>, slug: &str) -> Known {
    let addon = name.map_or_else(|| service_name(slug, 1), str::to_owned);
    Known { addon: Some(addon), ..Known::default() }
}

/// Looks for a name: the one that somebody wants, else the first one that is free. Afterwards the app is planned with
/// it.
async fn call(conn: &mut PgConnection, env: &EnvRow, new: &mut New) -> AppResult<Called> {
    let in_use = in_use(&mut *conn, env.project_id, env.id, None).await?;
    let taken = addon_variables::taken(&mut *conn, env.id, None).await?;
    let (name, clash) = match new.name.clone() {
        Some(name) => {
            let clash = plan_as(&mut new.app, &name, &in_use)?;
            (name, clash)
        }
        None => {
            let slug = new.app.from.as_ref().map(|(slug, _)| slug.clone()).unwrap_or_default();
            first_free(&mut new.app, &slug, &in_use)?
        }
    };
    let gives: Vec<&str> = new.app.plan.gives.iter().map(|gift| gift.name.as_str()).collect();
    let keys = addon_variables::choose(&gives, &name, &new.had, &new.wished, &taken).map_err(AppError::validation)?;
    let given = Given::new(gifts(&new.app.plan), &keys, &taken);
    let names = match &new.naming {
        Naming::OfTheCode => {
            let wants = repo::compute::newest_wants(&mut *conn, env.id).await?;
            wants.map(|wants| given.of_the_code(&wants)).unwrap_or_default()
        }
        Naming::Free { names, .. } => given.free(names),
        Naming::Said(names) => given.said(names).map_err(AppError::validation)?,
    };
    Ok(Called { name, keys, names, clash })
}

/// What adding it would make, and what it would be called.
#[derive(Serialize)]
pub struct AddonCheck {
    #[serde(flatten)]
    check: AppCheck,
    name: String,
    gives: Vec<AddonVariable>,
    names: Vec<AddonName>,
}

/// `POST /v1/environments/{id}/addons/check`. It makes nothing.
pub async fn check(state: &AppState, caller: &Caller, environment_id: Uuid, req: AddRequest) -> AppResult<AddonCheck> {
    let (env, access) = compute_access(state, caller, environment_id, None).await?;
    may_write(caller, &access, env.kind, env.project_id)?;
    ensure_on(state)?;
    ensure_found(state).await?;
    let mut new = look(state, caller, &env, req).await?;
    let space = space(state, env.workspace_id, &new.app.plan, false).await?;
    let mut conn = state.db.acquire().await?;
    let Called { name, keys, names, clash } = call(&mut conn, &env, &mut new).await?;
    conn.done();
    let wanted = |clash: &String| new.name.as_ref().is_some_and(|name| clash.starts_with(name));
    if clash.as_ref().is_some_and(wanted) {
        return Err(AppError::field("name", "taken"));
    }
    let mut errors = new.app.errors(&space);
    errors.extend(clash.map(|clash| AppFinding {
        service: None,
        key: None,
        line: None,
        column: None,
        code: "not_allowed",
        message: format!("Another service here is called `{clash}` already, as one of this app is"),
    }));
    let (gives, names) = (given(&new.app.plan, &keys), named_by_the_project(&new.app.plan, &names));
    Ok(AddonCheck { check: views::check(&new.app.plan, &new.app.images, &space, errors), name, gives, names })
}

/// `POST /v1/environments/{id}/addons`.
pub async fn add(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    req: AddRequest,
) -> AppResult<Outcome<Addon>> {
    let (env, access) = compute_access(state, caller, environment_id, None).await?;
    let held = may_write(caller, &access, env.kind, env.project_id)?;
    ensure_on(state)?;
    ensure_found(state).await?;
    let mut new = look(state, caller, &env, req).await?;
    let space = space(state, env.workspace_id, &new.app.plan, false).await?;
    new.app.refuse(&Space::default())?;
    if let Some(full) = space.error {
        return Err(AppError::capacity(full.message));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let Called { name, keys, names, clash } = call(&mut tx, &env, &mut new).await?;
        if let Some(clash) = clash {
            return Err(name_taken(&clash));
        }
        let detail = new.told(&name, keys.values().chain(names.keys()));
        if matches!(new.naming, Naming::OfTheCode) {
            // Whoever says yes has read these, and the code may be another one by then.
            new.naming = Naming::Free { names, said: false };
        }
        let approval = hold(&mut tx, state, &audit, &env, ApprovalAction::AddonAdd, &detail, &Wish::of(new)).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let (id, effects) = create(&mut tx, state, &audit, env.id, new, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(one(state, id, caller.principal.is_token()).await?))
}

/// Adds it to production. `approved`: what the audit log says of the approval that it waited for.
async fn create(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    environment_id: Uuid,
    new: New,
    approved: Option<Value>,
) -> AppResult<(Uuid, Effects)> {
    let env = repo::compute::lock_environment(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut *conn, env.project_id).await?.ok_or_else(AppError::not_found)?;
    ensure_room(&mut *conn, &env).await?;
    make(conn, state, audit, &env, new, approved).await
}

/// Makes it: its project, its services, its disks and its variables, and the deployment that starts it. The caller
/// holds the environment and its project. `approved`: as of [`create`].
async fn make(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    mut new: New,
    approved: Option<Value>,
) -> AppResult<(Uuid, Effects)> {
    let Called { name, keys, names, clash } = call(&mut *conn, env, &mut new).await?;
    if let Some(clash) = clash {
        return Err(name_taken(&clash));
    }
    let (id, inside_id) = repo::projects::insert_addon(&mut *conn, env, &name, &new_project_ref()?).await?;
    let row = NewAddon {
        id,
        inside_id,
        environment_id: env.id,
        name: &name,
        variables: &keys,
        names: &names,
        names_said: new.naming.is_said(),
        previews: new.previews,
    };
    // Before anything is written about it: the audit log finds its environment here.
    repo::addons::insert(&mut *conn, &row).await?;
    let inside = repo::compute::lock_environment(&mut *conn, inside_id).await?.ok_or_else(AppError::not_found)?;
    let (slug, revision) = new.app.from.clone().unzip();
    let facts = json!({
        "slug": slug,
        "revision": revision,
        "variables": keys.values().chain(names.keys()).collect::<Vec<_>>(),
        "previews": new.previews,
    });
    say(&mut *conn, audit, &inside, "addon.added", facts, approved.as_ref()).await?;
    let wanted = Wanted { audit, by_token: false, approved: approved.is_some(), git: None, disks: Disks::default() };
    deploy(&mut *conn, state, &inside, &new.app, wanted).await?;
    hand_over(&mut *conn, state, &inside, new.app.draft).await?;
    Ok((id, Effects { attention: vec![inside.id], ..Effects::default() }))
}

/// The project's services have what it gives from their next start on. Its passwords are made by now.
async fn hand_over(conn: &mut PgConnection, state: &AppState, inside: &EnvRow, draft: Draft) -> AppResult<()> {
    let sealed = repo::compute::sealed_variables(&mut *conn, inside.id).await?;
    let kept = variables_of(state, inside.id, sealed, false)?;
    let draft = Draft { kept, answers: Values::new(), ..draft };
    if let Ok(ready) = draft.plan().map_err(invalid)?.ready() {
        let gives: Vec<_> = ready.gives().map(|(name, value)| (name.to_owned(), value.to_string())).collect();
        addon_variables::write(conn, state, inside, &gives).await?;
    }
    Ok(())
}

/// An event about one. The log says where it was added ([`repo::audit::insert`]).
async fn say(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    inside: &EnvRow,
    action: &'static str,
    mut facts: Value,
    approved: Option<&Value>,
) -> AppResult<()> {
    if let Value::Object(facts) = &mut facts {
        facts.insert("environment_id".to_owned(), json!(inside.id));
        facts.extend(approved.and_then(Value::as_object).cloned().unwrap_or_default());
    }
    let id = inside.project_id;
    let resource = Resource::new("addon", id, &inside.project_name);
    let event = audit.event(Some(inside.workspace_id), action).resource(resource).project(id).meta(facts);
    Ok(repo::audit::insert(&mut *conn, &event).await?)
}

// ------------------------------------------------------------------ one that is there

/// A variable that it gives, without the passwords in it.
#[derive(Serialize)]
pub struct AddonVariable {
    /// In the catalogue.
    name: String,
    /// In the project.
    key: String,
    text: String,
}

fn given(plan: &Plan, keys: &Keys) -> Vec<AddonVariable> {
    let of = |gift: &oxa_compose::Gift| {
        let key = keys.get(&gift.name)?.clone();
        Some(AddonVariable { name: gift.name.clone(), key, text: gift.shown.clone() })
    };
    plan.gives.iter().filter_map(of).collect()
}

/// A name that the project has for a part of its address, without the passwords in it.
#[derive(Serialize)]
pub struct AddonName {
    key: String,
    part: String,
    text: String,
}

fn named_by_the_project(plan: &Plan, names: &Names) -> Vec<AddonName> {
    let of = |(key, part, text): (&str, &str, &str)| AddonName {
        key: key.to_owned(),
        part: part.to_owned(),
        text: text.to_owned(),
    };
    addon_names::texts(gifts(plan), names).into_iter().map(of).collect()
}

/// What its variables say, without the passwords in them.
fn gifts(plan: &Plan) -> impl Iterator<Item = (&str, &str)> {
    plan.gives.iter().map(|gift| (gift.name.as_str(), gift.shown.as_str()))
}

#[derive(Serialize)]
struct AddonService {
    service_id: Uuid,
    service_name: String,
    compose_name: String,
}

#[derive(Serialize)]
struct AddonVolume {
    id: Uuid,
    name: String,
    service_names: Vec<String>,
    bytes_used: Option<i64>,
}

/// What was added to an environment. No `Debug`: its questions have what somebody answered.
#[derive(Serialize)]
pub struct Addon {
    id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    slug: String,
    name: String,
    title: String,
    logo_url: String,
    revision: String,
    update: Option<NewerRevision>,
    variables: Vec<AddonVariable>,
    names: Vec<AddonName>,
    previews: AddonPreviews,
    questions: Vec<AppQuestion>,
    services: Vec<AddonService>,
    volumes: Vec<AddonVolume>,
    memory_mb: Option<i64>,
    /// The one that serves.
    deployment_id: Option<Uuid>,
    /// The newest one, while it does not serve.
    latest_deployment: Option<SummaryDeployment>,
    #[serde(with = "time::serde::rfc3339")]
    added_at: OffsetDateTime,
    added_by: Actor,
    #[serde(with = "time::serde::rfc3339::option")]
    removed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    purge_at: Option<OffsetDateTime>,
}

/// Whether an answer is nobody's to read.
fn is_secret(question: &Question, answer: &str) -> bool {
    question.kind == Kind::Secret || (question.kind == Kind::Url && answer.contains('@'))
}

/// What can be answered again, each with what it has now, but for secrets.
fn questions(version: &mut Version, withheld: bool) -> Vec<AppQuestion> {
    let kept = std::mem::take(&mut version.draft.kept);
    let Ok(plan) = version.draft.plan() else { return Vec::new() };
    let now = |question: &Question| {
        let own = kept.get(&question.name).filter(|_| !withheld).map(|text| text.to_string());
        let text = own.or_else(|| question.default.clone())?;
        (!is_secret(question, &text)).then_some(text)
    };
    plan.questions.iter().map(|question| views::question(question, now(question))).collect()
}

/// Of one that was removed: what it was, and what comes back with it. `by_token`: an API token asks, which reads
/// nothing of production in a version that no person has seen.
async fn shown(
    conn: &mut PgConnection,
    state: &AppState,
    catalogue: &Catalogue,
    addon: AddonRow,
    by_token: bool,
) -> AppResult<Addon> {
    let by_token = by_token && addon.environment_kind == EnvironmentKind::Production;
    let mut rows = repo::compute::services_of_project(&mut *conn, addon.id).await?;
    let mut versions = versions(&mut *conn, state, addon.inside_id, Some(&addon.name), &rows, by_token).await?;
    let mut disks = match addon.removed_at {
        Some(at) => repo::apps::volumes_deleted(&mut *conn, addon.inside_id, at).await?,
        None => repo::apps::volumes(&mut *conn, addon.inside_id).await?,
    };
    disks.retain(|disk| addon.removed_at.is_none() || disk.lost_at.is_none());
    let active = addon.active_deployment_id;
    let deployments = repo::compute::summary_deployments(&mut *conn, addon.inside_id, active).await?;

    let slug = addon.slug.clone().unwrap_or_default();
    let entry = catalogue.get(&slug);
    let there = addon.removed_at.is_none();
    // One that gives nothing any more is no version of this.
    let newest = entry.filter(|entry| !entry.gives.is_empty()).map(|entry| &**entry);
    let update = newer(newest, &versions).filter(|_| there);
    let volumes = volumes(disks, &versions).into_iter().map(|disk| AddonVolume {
        id: disk.id,
        name: disk.name,
        service_names: disk.service_names,
        bytes_used: disk.bytes_used,
    });
    let volumes = volumes.collect();
    // What serves; one that never has as it will be.
    let at = versions.iter().position(|version| version.row.serves).unwrap_or_default();
    let mut version = (at < versions.len()).then(|| versions.swap_remove(at));
    let latest = deployments.iter().find(|row| there && Some(row.id) != active).map(summary_of);
    if let (Some(version), Some(active), Some(_)) = (&mut version, active, &latest)
        && (!by_token || version.row.wanted)
        && let Some(sealed) = repo::compute::deployment_envs(&mut *conn, &[active]).await?.first()
    {
        // What the project has is from the values that this one began with. Others can have been given since.
        let now = std::mem::replace(&mut version.draft.kept, values_of(spec::open_env(&state.keyring, sealed)?));
        version.plan = version.draft.plan().ok();
        version.draft.kept = now;
    }
    let plan = version.as_ref().and_then(|version| version.plan.as_ref());
    let variables = plan.filter(|_| there).map(|plan| given(plan, &addon.variables)).unwrap_or_default();
    let names = plan.filter(|_| there).map(|plan| named_by_the_project(plan, &addon.names)).unwrap_or_default();
    let memory_mb = plan.and_then(views::memory_mb);
    let revision = version.as_ref().and_then(|version| version.row.source.revision.clone());
    let questions = version.as_mut().filter(|_| there).map(|version| {
        let withheld = by_token && !version.row.wanted;
        questions(version, withheld)
    });
    if !there {
        rows.clear();
    }
    let service = |row: &repo::compute::ServiceRow| {
        let compose = ServiceConfig::from_stored(&row.config).compose?;
        Some(AddonService { service_id: row.id, service_name: row.name.clone(), compose_name: compose.name })
    };
    let added_by = addon.added_by();
    Ok(Addon {
        id: addon.id,
        project_id: addon.project_id,
        environment_id: addon.environment_id,
        logo_url: entry.map_or_else(|| format!("/v1/apps/{slug}/logo"), |entry| entry.logo_url()),
        title: addon.title.unwrap_or_else(|| slug.clone()),
        slug,
        name: addon.name,
        revision: revision.unwrap_or_default(),
        update,
        variables,
        names,
        previews: addon.previews,
        questions: questions.unwrap_or_default(),
        services: rows.iter().filter_map(service).collect(),
        volumes,
        memory_mb,
        deployment_id: active,
        latest_deployment: latest,
        added_at: addon.added_at,
        added_by,
        removed_at: addon.removed_at,
        purge_at: addon.purge_at,
    })
}

/// `GET /v1/environments/{id}/addons`.
pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<Addon>> {
    let (env, access) = compute_access(state, caller, environment_id, None).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_on(state)?;
    let catalogue = catalogue::list(state).await?;
    let mut conn = state.db.acquire().await?;
    let mut all = Vec::new();
    for addon in repo::addons::of_environment(&mut *conn, env.id).await? {
        all.push(shown(&mut conn, state, &catalogue, addon, caller.principal.is_token()).await?);
    }
    conn.done();
    Ok(all)
}

/// `GET /v1/addons/{id}`.
pub async fn get(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Addon> {
    let (addon, access) = addon_access(state, caller, id).await?;
    access.require_in_project(Action::ComputeRead, addon.project_id)?;
    ensure_on(state)?;
    one(state, addon.id, caller.principal.is_token()).await
}

async fn one(state: &AppState, id: Uuid, by_token: bool) -> AppResult<Addon> {
    let catalogue = catalogue::list(state).await?;
    let mut conn = state.db.acquire().await?;
    let addon = repo::addons::get(&mut *conn, id).await?.ok_or_else(AppError::not_found)?;
    let addon = shown(&mut conn, state, &catalogue, addon, by_token).await?;
    conn.done();
    Ok(addon)
}

/// A variable that it gives, whole.
#[derive(Serialize)]
pub struct Revealed {
    name: String,
    key: String,
    value: String,
}

/// `POST /v1/addons/{id}/variables/reveal`: what it gives with the passwords, to a person who is an admin. Nothing else
/// answers them.
pub async fn reveal(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Vec<Revealed>> {
    let Principal::Account(account) = &caller.principal else { return Err(AppError::forbidden()) };
    let (addon, access) = addon_access(state, caller, id).await?;
    access.require_in_project(Action::AddonSecretsRead, addon.project_id)?;
    ensure_on(state)?;
    state.limits.reveal_account.check(&account.account_id)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let inside = repo::compute::environment(&mut *tx, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
    let all = addon_variables::open(&mut tx, state, &addon).await?;
    // Written before the answer: no secret leaves without its audit event.
    let names: Vec<&str> = all.iter().map(|(_, key, _)| key.as_str()).collect();
    say(&mut tx, &audit, &inside, "addon.credentials_revealed", json!({ "variables": names }), None).await?;
    tx.commit().await?;
    Ok(all.into_iter().map(|(name, key, value)| Revealed { name, key, value }).collect())
}

// ------------------------------------------------------------------ changes

/// What is to be different. No `Debug`: a new answer can be a password.
#[derive(Default, Serialize, Deserialize)]
struct Change {
    values: BTreeMap<String, String>,
    variables: Keys,
    names: Option<Names>,
    previews: Option<AddonPreviews>,
    /// It was removed and comes back, and nothing else is different.
    #[serde(default)]
    recover: bool,
}

/// `PATCH /v1/addons/{id}`. New answers start it anew, and nothing else does.
pub async fn change(state: &AppState, caller: &Caller, id: Uuid, req: ChangeRequest) -> AppResult<Outcome<Addon>> {
    let (addon, access) = addon_access(state, caller, id).await?;
    let held = may_write(caller, &access, addon.environment_kind, addon.project_id)?;
    ensure_on(state)?;
    let mut errors = Vec::new();
    let said = said(req.values, None, &mut errors);
    let variables = wished(req.variables, req.names.as_ref(), &mut errors);
    let previews = previews(req.previews.as_deref(), &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    ensure_there(addon.removed_at)?;
    if previews.is_some() && addon.environment_kind != EnvironmentKind::Production {
        return Err(not_in_preview("What a preview gets is said in production."));
    }
    let values = texts(&said.values);
    let change = Change { values, variables, names: req.names, previews, recover: false };
    let by_token = caller.principal.is_token();
    let nothing = change.variables.is_empty() && change.names.is_none() && change.previews.is_none();
    if change.values.is_empty() && nothing {
        return Ok(Outcome::Applied(one(state, id, by_token).await?));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let inside = repo::compute::environment(&mut *tx, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
        renamed(&mut tx, state, &addon, &change).await?;
        if !said.values.is_empty() {
            let known = known(&mut tx, state, &addon, true).await?;
            ensure_answerable(state, &known, &said.values)?;
        }
        let detail = change.told(&addon.name);
        let action = ApprovalAction::AddonChange;
        let approval = hold(&mut tx, state, &audit, &inside, action, &detail, &change).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    let effects = apply(&mut tx, state, &audit, addon.inside_id, change, None).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(one(state, id, by_token).await?))
}

fn texts(values: &Values) -> BTreeMap<String, String> {
    values.iter().map(|(name, value)| (name.clone(), value.to_string())).collect()
}

fn values_of(texts: BTreeMap<String, String>) -> Values {
    texts.into_iter().map(|(name, text)| (name, text.into())).collect()
}

/// [`known_in`] of an add-on. `by_token`: without what its variables have in production.
async fn known(conn: &mut PgConnection, state: &AppState, addon: &AddonRow, by_token: bool) -> AppResult<Known> {
    let env = repo::environments::inside(&mut *conn, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
    Ok(Known { addon: Some(addon.name.clone()), ..known_in(&mut *conn, state, &env, by_token).await? })
}

/// What its variables are called after the change, and the names that the project has beside these.
async fn renamed(
    conn: &mut PgConnection,
    state: &AppState,
    addon: &AddonRow,
    change: &Change,
) -> AppResult<(Keys, Names)> {
    let taken = addon_variables::taken(&mut *conn, addon.environment_id, Some(addon.id)).await?;
    let gives: Vec<&str> = addon.variables.keys().map(String::as_str).collect();
    // Those that stay are as good as taken.
    let stay = addon.names.keys().filter(|_| change.names.is_none());
    let all = taken.iter().chain(stay).cloned().collect();
    let keys = addon_variables::choose(&gives, &addon.name, &addon.variables, &change.variables, &all);
    let keys = keys.map_err(AppError::validation)?;
    let names = match &change.names {
        Some(names) => {
            let values = addon_variables::own(conn, state, addon).await?;
            Given::new(addon_variables::read(&values), &keys, &taken).said(names).map_err(AppError::validation)?
        }
        None => addon.names.clone(),
    };
    Ok((keys, names))
}

/// Refuses an answer that nobody has asked for. A person is asked for some, and the file has a default for others. A
/// password that was made when it was added stays: a database reads it at its very first start and never again.
fn ensure_answerable(state: &AppState, known: &Known, answers: &Values) -> AppResult<()> {
    let source = known.source.as_ref().ok_or_else(AppError::not_found)?;
    let draft = Draft {
        addon: known.addon.clone(),
        answers: answers.clone(),
        databases: app_databases::available(state),
        names: known.names.clone(),
        ..source.draft(known.from.is_some()).0
    };
    let plan = draft.plan().map_err(invalid)?;
    let wrong = |name: &String| {
        if let Some((_, wrong)) = plan.wrong.iter().find(|(wrong, _)| wrong == name) {
            return Some(code_of(*wrong));
        }
        let asked = plan.questions.iter().any(|question| question.name == *name);
        (!asked && !plan.variables.iter().any(|(known, _)| known == name)).then_some("not_allowed")
    };
    let field = |name: &String| Some(FieldError::new(format!("values.{name}"), wrong(name)?));
    let errors: Vec<_> = answers.keys().filter_map(field).collect();
    if errors.is_empty() { Ok(()) } else { Err(AppError::validation(errors)) }
}

/// Changes it. `approved`: as of [`create`].
async fn apply(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    inside_id: Uuid,
    change: Change,
    approved: Option<Value>,
) -> AppResult<Effects> {
    let inside = repo::compute::lock_environment(&mut *conn, inside_id).await?.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut *conn, inside.project_id).await?.ok_or_else(AppError::not_found)?;
    let mut addon = repo::addons::get(&mut *conn, inside.project_id).await?.ok_or_else(AppError::not_found)?;
    ensure_there(addon.removed_at)?;
    let mut facts = json!({});
    if let Some(previews) = change.previews.filter(|previews| *previews != addon.previews) {
        addon.previews = previews;
        repo::addons::set(&mut *conn, &addon).await?;
        facts["previews"] = json!(previews);
    }
    if !change.variables.is_empty() || change.names.is_some() {
        let (keys, names) = renamed(&mut *conn, state, &addon, &change).await?;
        let mut new = keys.clone();
        new.retain(|name, key| addon.variables.get(name) != Some(key));
        if !new.is_empty() {
            facts["variables"] = json!(new);
        }
        if names != addon.names {
            facts["names"] = json!(names);
        }
        if change.names.is_some() && !addon.names_said {
            addon.names_said = true;
            repo::addons::set(&mut *conn, &addon).await?;
        }
        addon_variables::rename(&mut *conn, state, &addon, &keys, &names).await?;
    }
    let mut effects = Effects::default();
    if !change.values.is_empty() {
        let known = known(&mut *conn, state, &addon, false).await?;
        let values = values_of(change.values);
        ensure_answerable(state, &known, &values)?;
        // The version that the next one begins with.
        let source = known.source.as_ref().ok_or_else(AppError::not_found)?;
        let origin = as_it_is(source, known.from.clone());
        let app = examine(state, None, origin, known, Said { values, ..Said::default() }).await?;
        app.refuse(&Space::default())?;
        // Nothing is left when they are what it has already.
        if !app.plan.keep.is_empty() {
            facts["values"] = json!(app.plan.keep.iter().map(|(name, _)| name).collect::<Vec<_>>());
            let approved = approved.is_some();
            let wanted = Wanted { audit, by_token: false, approved, git: None, disks: Disks::default() };
            deploy(&mut *conn, state, &inside, &app, wanted).await?;
            effects.attention.push(inside.id);
        }
    }
    if facts != json!({}) {
        say(&mut *conn, audit, &inside, "addon.changed", facts, approved.as_ref()).await?;
    }
    Ok(effects)
}

/// The same version with the same images: nobody is asked for them again.
fn as_it_is(source: &Source, from: Option<(String, String)>) -> Origin {
    let images = source.images.values().map(|image| (image.text.clone(), image.clone())).collect();
    Origin { images, ..Origin::again(source, from) }
}

// ------------------------------------------------------------------ newer versions

/// What an update does with the disks, as an app's.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpdateRequest {
    without_backup: bool,
    empty_disks: bool,
}

/// The version that serves, with the entry of the catalogue that it is. Of one that never has: the newest.
async fn serving(
    conn: &mut PgConnection,
    state: &AppState,
    inside: &EnvRow,
    known: &mut Known,
) -> AppResult<(Source, Option<(String, String)>)> {
    let served = match inside.active_deployment_id {
        Some(deployment) => repo::apps::source_of(&mut *conn, deployment).await?,
        None => None,
    };
    match served {
        Some(row) => Ok((Source::open(&state.keyring, &row)?, row.slug.zip(row.revision))),
        None => Ok((known.source.take().ok_or_else(AppError::not_found)?, known.from.clone())),
    }
}

/// Holds everything that its names are about: where it was added, so that nobody takes one there meanwhile, and then
/// what it is inside. It is read once more after that: somebody may have changed it a moment ago.
async fn lock(conn: &mut PgConnection, id: Uuid) -> AppResult<(AddonRow, EnvRow)> {
    let addon = repo::addons::get(&mut *conn, id).await?.ok_or_else(AppError::not_found)?;
    let around = repo::compute::lock_environment(&mut *conn, addon.environment_id).await?;
    around.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut *conn, addon.project_id).await?.ok_or_else(AppError::not_found)?;
    let inside = repo::compute::lock_environment(&mut *conn, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut *conn, addon.id).await?.ok_or_else(AppError::not_found)?;
    let addon = repo::addons::get(&mut *conn, id).await?.ok_or_else(AppError::not_found)?;
    Ok((addon, inside))
}

/// `POST /v1/addons/{id}/update`: the newest revision of the catalogue, or the same again. What an API token wants in
/// production waits as every deployment of a token does.
pub async fn update(state: &AppState, caller: &Caller, id: Uuid, req: UpdateRequest) -> AppResult<Uuid> {
    let (addon, access) = addon_access(state, caller, id).await?;
    let held = may_write(caller, &access, addon.environment_kind, addon.project_id)?;
    ensure_on(state)?;
    ensure_there(addon.removed_at)?;
    let by_token = caller.principal.is_token();
    let mut conn = state.db.acquire().await?;
    let known = known(&mut conn, state, &addon, by_token).await?;
    conn.done();
    let entry = match addon.slug.as_deref() {
        Some(slug) => catalogue::get(state, slug).await?,
        None => None,
    };
    let origin = match (entry.filter(|entry| !entry.gives.is_empty()), &known.source) {
        (Some(entry), _) => Origin::of_catalogue(&entry),
        (None, Some(source)) => Origin::again(source, known.from.clone()),
        (None, None) => return Err(AppError::not_found()),
    };
    let app = examine(state, Some(caller.principal.person()), origin, known, Said::default()).await?;
    app.refuse(&space(state, addon.workspace_id, &app.plan, true).await?)?;

    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let (addon, inside) = lock(&mut tx, id).await?;
    ensure_there(addon.removed_at)?;
    // It may have more services than the one before.
    let in_use = in_use(&mut tx, addon.project_id, addon.environment_id, Some(addon.id)).await?;
    if let Some(clash) = clash_of(&app.plan, &in_use) {
        return Err(name_taken(&clash));
    }
    let disks = Disks { without_backup: req.without_backup, empty: req.empty_disks };
    let wanted = Wanted { audit: &audit, by_token, approved: false, git: None, disks };
    let deployment = deploy(&mut tx, state, &inside, &app, wanted).await?.id;
    if !held {
        let revision = app.from.as_ref().map(|(_, revision)| revision);
        let facts = json!({ "revision": revision, "deployment_id": deployment });
        say(&mut tx, &audit, &inside, "addon.updated", facts, None).await?;
    }
    Effects { attention: vec![inside.id], ..Effects::default() }.commit(state, tx).await?;
    Ok(deployment)
}

// ------------------------------------------------------------------ removing it, and taking that back

/// `DELETE /v1/addons/{id}`: it stops, and what it gave goes at once. For a day it can come back.
pub async fn remove(state: &AppState, caller: &Caller, id: Uuid, req: ConfirmNameRequest) -> AppResult<Outcome<()>> {
    let (addon, held) = removable(state, caller, id).await?;
    ensure_not_removed(&addon)?;
    if req.confirm_name.as_deref() != Some(addon.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the name of the add-on exactly to confirm that it goes.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let inside = repo::compute::environment(&mut *tx, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
        let gives = listed(all_names(&addon));
        let detail = format!("Remove {}. What it gives goes at once ({gives}), and its disks a day later", addon.name);
        let action = ApprovalAction::AddonRemove;
        let approval = hold(&mut tx, state, &audit, &inside, action, &detail, &json!({})).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    take_away(&mut tx, state, &audit, id, None).await?.commit(state, tx).await?;
    Ok(Outcome::Applied(()))
}

/// `POST /v1/addons/{id}/recover`: the version that served last, with its disks and its values.
pub async fn recover(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Outcome<Addon>> {
    let (addon, held) = removable(state, caller, id).await?;
    recoverable(&addon)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let inside = repo::compute::environment(&mut *tx, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
        ensure_disks(&mut tx, &addon, &inside).await?;
        let detail = format!("Bring {} back, which was removed", addon.name);
        let change = Change { recover: true, ..Change::default() };
        let action = ApprovalAction::AddonChange;
        let approval = hold(&mut tx, state, &audit, &inside, action, &detail, &change).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }
    bring_back(&mut tx, state, &audit, id, None).await?.commit(state, tx).await?;
    Ok(Outcome::Applied(one(state, id, caller.principal.is_token()).await?))
}

/// An add-on for who may remove it, which is also who may take that back. `true`: an API token wants it in production,
/// and a person has to say yes.
async fn removable(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<(AddonRow, bool)> {
    let (addon, access) = addon_access(state, caller, id).await?;
    access.require_in_project(Action::AddonRemove, addon.project_id)?;
    ensure_on(state)?;
    let held = addon.environment_kind == EnvironmentKind::Production && caller.principal.is_token();
    Ok((addon, held))
}

fn ensure_not_removed(addon: &AddonRow) -> AppResult<()> {
    match addon.removed_at {
        Some(_) => Err(AppError::conflict(ErrorCode::Conflict, "It was removed already.")),
        None => Ok(()),
    }
}

/// Whether one can come back. Its disks are deleted when its day is over, whoever wants it back in the last minute.
fn recoverable(addon: &AddonRow) -> AppResult<()> {
    match addon.purge_at {
        None => Err(AppError::conflict(ErrorCode::Conflict, "It was not removed.")),
        Some(at) if at < OffsetDateTime::now_utc() + Duration::minutes(1) => {
            Err(AppError::conflict(ErrorCode::Conflict, "Its day is over, and its disks are being deleted."))
        }
        Some(_) => Ok(()),
    }
}

/// Nor can it without them: it would look like the one that somebody wants back, and be empty. One that never ran has
/// kept nothing on them, and in a preview, where nobody can add another one, it begins anew.
async fn ensure_disks(conn: &mut PgConnection, addon: &AddonRow, inside: &EnvRow) -> AppResult<()> {
    let Some(at) = addon.removed_at else { return Ok(()) };
    if inside.kind != EnvironmentKind::Production || inside.active_deployment_id.is_none() {
        return Ok(());
    }
    if !repo::apps::volumes_deleted(conn, inside.id, at).await?.iter().any(|disk| disk.lost_at.is_some()) {
        return Ok(());
    }
    Err(AppError::conflict(
        ErrorCode::DisksLost,
        "The server with its disks is gone, so it cannot come back. Add a new one instead.",
    ))
}

/// Removes it. `approved`: as of [`create`].
async fn take_away(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    id: Uuid,
    approved: Option<Value>,
) -> AppResult<Effects> {
    let (addon, inside) = lock(&mut *conn, id).await?;
    ensure_not_removed(&addon)?;
    // What others hold while they wait for a server comes before the servers.
    repo::addons::take_back(&mut *conn, id, &[]).await?;
    let open = repo::compute::open_deployments(&mut *conn, inside.id).await?;
    // Every server that anything below is about, all at once and in their order.
    let placed = repo::compute::instance_nodes(&mut *conn, &[inside.id], None).await?;
    let mut nodes: Vec<Uuid> = placed.iter().map(|(_, node)| *node).collect();
    nodes.extend(repo::apps::volumes(&mut *conn, inside.id).await?.iter().filter_map(|disk| disk.node_id));
    nodes.extend(repo::app_restores::open_on(&mut *conn, inside.id).await?);
    for deployment in &open {
        nodes.extend(repo::prefetch::asked_by(&mut *conn, deployment.id).await?);
    }
    nodes.sort();
    nodes.dedup();
    repo::fleet::lock_nodes(&mut *conn, &nodes).await?;

    let mut effects = Effects::default();
    for deployment in &open {
        effects.merge(call_off(&mut *conn, state, audit, &inside, deployment, true).await?);
    }
    let instances: Vec<Uuid> = placed.iter().map(|(instance, _)| *instance).collect();
    repo::compute::delete_instances(&mut *conn, &instances).await?;
    // Without these nobody starts it again, and it is in no list of what runs.
    repo::compute::delete_runtimes_left_out(&mut *conn, inside.id, &[]).await?;
    repo::apps::delete_volumes_of(&mut *conn, &[inside.id]).await?;
    effects.merge(app_databases::end(&mut *conn, None, Some(inside.id)).await?);
    repo::addons::remove(&mut *conn, id).await?;
    effects.bumped.extend(repo::fleet::bump_generations(&mut *conn, &nodes, false).await?);
    effects.kick = true;
    effects.restart.clear();

    let facts = json!({ "variables": all_names(&addon).collect::<Vec<_>>() });
    say(conn, audit, &inside, "addon.removed", facts, approved.as_ref()).await?;
    Ok(effects)
}

/// Brings one back that was removed: its disks are there, and what served last starts with them. Others may have taken
/// its name or those of its variables; then it gets the next ones that are free. `approved`: as of [`create`].
async fn bring_back(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    id: Uuid,
    approved: Option<Value>,
) -> AppResult<Effects> {
    let (addon, mut inside) = lock(&mut *conn, id).await?;
    recoverable(&addon)?;
    ensure_disks(&mut *conn, &addon, &inside).await?;
    ensure_one_more(&mut *conn, addon.project_id, addon.environment_id).await?;
    let mut known = known(&mut *conn, state, &addon, false).await?;
    let (source, from) = serving(&mut *conn, state, &inside, &mut known).await?;
    let mut app = examine(state, None, as_it_is(&source, from), known, Said::default()).await?;
    app.refuse(&Space::default())?;

    let in_use = in_use(&mut *conn, addon.project_id, addon.environment_id, Some(id)).await?;
    let mut clash = clash_of(&app.plan, &in_use);
    if clash.as_ref().is_some_and(|clash| clash.starts_with(&addon.name)) {
        app.draft.names.clear();
        (inside.project_name, clash) = first_free(&mut app, without_number(&addon.name), &in_use)?;
    }
    if let Some(clash) = clash {
        return Err(name_taken(&clash));
    }
    // Before it is back: until then it may have the name of another one.
    if inside.project_name != addon.name {
        let rows = repo::compute::services_of_project(&mut *conn, id).await?;
        let of = |row: &repo::compute::ServiceRow| {
            let compose = ServiceConfig::from_stored(&row.config).compose?;
            let service = app.plan.services.iter().find(|service| service.compose_name == compose.name)?;
            Some((row.id, service.name.as_str()))
        };
        let names: Vec<_> = rows.iter().filter_map(of).collect();
        repo::addons::rename(&mut *conn, id, &inside.project_name, &names).await?;
        app.draft.names = names_of(&repo::compute::services_of_project(&mut *conn, id).await?);
    }
    repo::addons::bring_back(&mut *conn, &addon).await?;
    // Its disks were backed up while it ran, and nothing has written to them since.
    let disks = Disks { without_backup: true, empty: false };
    let wanted = Wanted { audit, by_token: false, approved: approved.is_some(), git: None, disks };
    deploy(&mut *conn, state, &inside, &app, wanted).await?;
    hand_over(&mut *conn, state, &inside, app.draft).await?;

    let now = repo::addons::get(&mut *conn, id).await?.ok_or_else(AppError::not_found)?;
    let facts = json!({ "name": now.name, "variables": all_names(&now).collect::<Vec<_>>() });
    say(conn, audit, &inside, "addon.recovered", facts, approved.as_ref()).await?;
    Ok(Effects { attention: vec![inside.id], ..Effects::default() })
}

/// `redis` of `redis-2`: what the names of all like it begin with.
fn without_number(name: &str) -> &str {
    let number = |end: &str| !end.is_empty() && end.bytes().all(|sign| sign.is_ascii_digit());
    name.rsplit_once('-').filter(|(_, end)| number(end)).map_or(name, |(base, _)| base)
}

/// Those whose day is over are gone for good (part of the deployment controller's pass). Their servers are told to
/// delete the disks beside this, and the shared Postgres drops their databases.
pub async fn purge(conn: &mut PgConnection, effects: &mut Effects) -> AppResult<()> {
    for id in repo::addons::due(&mut *conn, PURGED_AT_ONCE).await? {
        let mut tx = conn.begin().await?;
        let ended = on_owner_deleting(&mut tx, None, Some(id), None).await?;
        if repo::addons::purge(&mut *tx, id).await? {
            tx.commit().await?;
            effects.merge(ended);
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ previews

/// A new preview gets what production has, unless somebody has said that previews get none of it: the same version
/// with the same names and answers, but empty, and with passwords of its own (addons.md "Previews"). The caller holds
/// the project, and has made the environment in this transaction and written the variables that it begins with: a name
/// that one of these has stays theirs.
pub async fn for_preview(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    project_id: Uuid,
    environment_id: Uuid,
) -> AppResult<Effects> {
    let mut effects = Effects::default();
    if !crate::apps::on(&state.config) {
        return Ok(effects);
    }
    let Some(production) = repo::compute::production_environment(&mut *conn, project_id).await? else {
        return Ok(effects);
    };
    let env = repo::compute::environment(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)?;
    for addon in repo::addons::of_environment(&mut *conn, production.id).await? {
        if addon.removed_at.is_some() || addon.previews != AddonPreviews::Own {
            continue;
        }
        let id = addon.id;
        // A savepoint: a preview is made without one that cannot be made for it.
        let mut attempt = conn.begin().await?;
        match copy(&mut attempt, state, audit, &env, addon).await {
            Ok(made) => {
                attempt.commit().await?;
                effects.merge(made);
            }
            Err(err) if err.status().is_server_error() => return Err(err),
            // Such as one that needs a secret: production's is not for a preview.
            Err(err) => {
                attempt.rollback().await?;
                tracing::warn!(addon_id = %id, error = ?err, "a preview is made without what production has");
            }
        }
    }
    Ok(effects)
}

/// Adds to a preview what is like this one of production.
async fn copy(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    addon: AddonRow,
) -> AppResult<Effects> {
    let new = like(&mut *conn, state, addon).await?;
    Ok(make(conn, state, audit, env, new, None).await?.1)
}

async fn like(conn: &mut PgConnection, state: &AppState, addon: AddonRow) -> AppResult<New> {
    let inside = repo::compute::environment(&mut *conn, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
    let mut known = known(&mut *conn, state, &addon, false).await?;
    let (source, from) = serving(&mut *conn, state, &inside, &mut known).await?;
    let (name, databases) = (Some(addon.name.clone()), app_databases::available(state));
    let draft = Draft { addon: name.clone(), databases, ..source.draft(from.is_some()).0 };
    let plan = draft.plan().map_err(invalid)?;
    let answer = |question: &Question| {
        let text = known.kept.get(&question.name)?;
        let own = question.generated || is_secret(question, text);
        (!own).then(|| (question.name.clone(), text.clone()))
    };
    let said = Said { values: plan.questions.iter().filter_map(answer).collect(), ..Said::default() };
    let fresh = Known { addon: name.clone(), ..Known::default() };
    let app = examine(state, None, as_it_is(&source, from), fresh, said).await?;
    app.refuse(&Space::default())?;
    let naming = Naming::Free { names: addon.names, said: addon.names_said };
    Ok(New { app, name, wished: Keys::new(), had: addon.variables, naming, previews: AddonPreviews::Own })
}

// ------------------------------------------------------------------ what the code reads

/// What an environment has for the servers that the code of its project works with ([`Wants::addons`]).
#[derive(Default)]
pub struct ForCode {
    /// The kinds of which there is one at least.
    pub kinds: BTreeSet<&'static str>,
    /// The names that the code has and an add-on can have, beside those that it has. Nobody has been asked which one is
    /// meant, so there are none for a kind of which there are two, nor for one whose names somebody has said.
    names: Vec<(AddonRow, Names)>,
}

impl ForCode {
    /// In words for whoever says yes: `CACHE_HOST of redis`.
    pub fn told(&self) -> Vec<String> {
        let of = |(addon, names): &(AddonRow, Names)| {
            names.keys().map(|name| format!("{name} of {}", addon.name)).collect::<Vec<_>>()
        };
        self.names.iter().flat_map(of).collect()
    }
}

/// Looks at the add-ons of an environment for the code of its next deployment.
pub async fn for_code(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    wants: &Wants,
) -> AppResult<ForCode> {
    let mut found = ForCode::default();
    if wants.addons.is_empty() {
        return Ok(found);
    }
    let mut of_a_kind: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for addon in repo::addons::of_environment(&mut *conn, environment_id).await? {
        if addon.removed_at.is_none() {
            let values = addon_variables::own(&mut *conn, state, &addon).await?;
            if let Some(kind) = addon_names::kind(addon_variables::read(&values)) {
                found.kinds.insert(kind);
                of_a_kind.entry(kind).or_default().push((addon, values));
            }
        }
    }
    // Two kinds can have one name: the first one has it then.
    let mut new = BTreeSet::new();
    for (kind, mut all) in of_a_kind {
        let Some((addon, values)) = all.pop().filter(|(addon, _)| all.is_empty() && !addon.names_said) else {
            continue;
        };
        let Some(names) = wants.addons.get(kind) else { continue };
        let mut taken = addon_variables::taken(&mut *conn, environment_id, Some(addon.id)).await?;
        taken.extend(new.iter().cloned());
        let mut names = Given::new(addon_variables::read(&values), &addon.variables, &taken).free(names);
        names.retain(|name, _| !addon.names.contains_key(name));
        new.extend(names.keys().cloned());
        if !names.is_empty() {
            found.names.push((addon, names));
        }
    }
    Ok(found)
}

/// Holds the environments that the add-ons of an environment run in: whoever writes what one gives does it under this
/// lock. The caller holds the environment itself, and has written none of its variables yet.
pub async fn hold_inside(conn: &mut PgConnection, environment_id: Uuid) -> AppResult<()> {
    let addons = repo::addons::of_environment(&mut *conn, environment_id).await?;
    let mut inside: Vec<Uuid> = addons.iter().map(|addon| addon.inside_id).collect();
    inside.sort();
    for id in inside {
        repo::compute::lock_environment(&mut *conn, id).await?;
    }
    Ok(())
}

/// Gives the names, and answers with them. The caller holds the environments ([`hold_inside`]).
pub async fn give_names(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    found: ForCode,
) -> AppResult<Vec<String>> {
    let mut given = Vec::new();
    for (addon, new) in found.names {
        let mut names = addon.names.clone();
        names.extend(new.clone());
        // A savepoint: somebody who sets one of them at this moment has it, and the deployment goes on.
        let mut attempt = conn.begin().await?;
        match addon_variables::rename(&mut attempt, state, &addon, &addon.variables, &names).await {
            Ok(()) => attempt.commit().await?,
            Err(err) if err.status().is_server_error() => return Err(err),
            Err(_) => {
                attempt.rollback().await?;
                continue;
            }
        }
        let inside = repo::compute::environment(&mut *conn, addon.inside_id).await?.ok_or_else(AppError::not_found)?;
        say(&mut *conn, audit, &inside, "addon.changed", json!({ "names": names }), None).await?;
        given.extend(new.into_keys());
    }
    Ok(given)
}

// ------------------------------------------------------------------ what waits for a yes

/// What an API token wants to add, with everything that is needed to do it later. Answers can be passwords: it is
/// stored sealed, and nobody can print it.
#[derive(Serialize, Deserialize)]
struct Wish {
    slug: String,
    revision: String,
    compose: String,
    settings: Option<String>,
    images: Images,
    values: BTreeMap<String, String>,
    name: Option<String>,
    variables: Keys,
    naming: Naming,
    previews: AddonPreviews,
}

impl Wish {
    fn of(new: New) -> Self {
        let New { app, name, wished, naming, previews, .. } = new;
        let (slug, revision) = app.from.unwrap_or_default();
        Self {
            slug,
            revision,
            compose: app.draft.compose,
            settings: app.settings,
            images: app.images,
            values: texts(&app.draft.answers),
            name,
            variables: wished,
            naming,
            previews,
        }
    }

    /// The same once more, as it was when somebody asked for it.
    async fn again(self, state: &AppState) -> AppResult<New> {
        let Self { slug, revision, compose, settings, images, values, name, variables, naming, previews } = self;
        let known = named(name.as_deref(), &slug);
        let origin = Origin { compose, settings, from: Some((slug, revision)), images, ..Origin::default() };
        let said = Said { values: values_of(values), ..Said::default() };
        let app = examine(state, None, origin, known, said).await?;
        app.refuse(&Space::default())?;
        Ok(New { app, name, wished: variables, had: Keys::new(), naming, previews })
    }
}

fn listed<'a>(names: impl Iterator<Item = &'a String>) -> String {
    names.map(String::as_str).collect::<Vec<_>>().join(", ")
}

/// What all that it gives is called.
fn all_names(addon: &AddonRow) -> impl Iterator<Item = &String> {
    addon.variables.values().chain(addon.names.keys())
}

impl New {
    /// In words for whoever says yes. Names only, never a value.
    fn told<'a>(&self, name: &str, gives: impl Iterator<Item = &'a String>) -> String {
        let title = self.app.draft.settings.as_ref().and_then(|settings| settings.name.as_deref());
        let title = title.unwrap_or("an app of the catalogue");
        let mut told = format!("Add {title} as {name}. It gives {}", listed(gives));
        if !self.app.draft.answers.is_empty() {
            told += &format!(". Answered: {}", listed(self.app.draft.answers.keys()));
        }
        told
    }
}

impl Change {
    /// As [`New::told`].
    fn told(&self, name: &str) -> String {
        let mut parts = Vec::new();
        if !self.values.is_empty() {
            parts.push(format!("new answers for {}", listed(self.values.keys())));
        }
        parts.extend(self.variables.iter().map(|(name, key)| format!("{name} is called {key}")));
        parts.extend(self.names.as_ref().map(|names| {
            let all: Vec<String> = names.iter().map(|(name, part)| format!("{name} ({part})")).collect();
            let all = if all.is_empty() { "none".to_owned() } else { all.join(", ") };
            format!("the project's own names for it: {all}")
        }));
        parts.extend(self.previews.map(|previews| match previews {
            AddonPreviews::Own => "new previews get one of their own".to_owned(),
            AddonPreviews::None => "new previews get none".to_owned(),
        }));
        format!("Change {name}: {}", parts.join("; "))
    }
}

/// An API token wants something in production, and somebody has to say yes. `env`: what it is about, the environment
/// that one is to be added to, or the one that it is inside.
async fn hold(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    action: ApprovalAction,
    detail: &str,
    wanted: &impl Serialize,
) -> AppResult<Approval> {
    let id = Uuid::now_v7();
    let mut plain = serde_json::to_vec(wanted).map_err(AppError::internal)?;
    let sealed = state.keyring.seal(&plain, Aad::ApprovalValue { approval_id: id });
    plain.fill(0);
    let sealed: Sealed = sealed?;
    let new = NewApproval {
        id,
        workspace_id: env.workspace_id,
        project_id: Some(env.project_id),
        environment_id: Some(env.id),
        action,
        key: None,
        replaces_existing: false,
        value: Some(&sealed),
        requested_by: &audit.actor,
        reason: audit.reason.as_deref(),
        database: None,
        compute: Some(ComputeTarget {
            deployment_id: None,
            service_id: None,
            detail: detail.to_owned(),
            params: json!({}),
            fingerprint: None,
        }),
        billing: None,
        end_user: None,
    };
    let held = repo::approvals::insert(&mut *conn, &new).await?;
    let event = audit
        .event(Some(env.workspace_id), "approval.requested")
        .resource(Resource::new("approval", id, action.as_str()))
        .project(env.project_id)
        .meta(json!({
            "approval_action": action,
            "environment_id": env.id,
            "has_reason": audit.reason.is_some(),
        }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(held)
}

fn open<T: DeserializeOwned>(state: &AppState, locked: &Locked) -> AppResult<T> {
    let (Some(key_id), Some(sealed)) = (locked.value_key_id.as_deref(), locked.value_sealed.as_deref()) else {
        return Err(AppError::internal("a pending approval has no sealed value"));
    };
    let mut plain = state.keyring.open(key_id, sealed, Aad::ApprovalValue { approval_id: locked.id })?;
    // What serde says can have a value in it.
    let wanted = serde_json::from_slice(&plain).map_err(|_| AppError::internal("what was held cannot be read"));
    plain.fill(0);
    wanted
}

/// Somebody said yes.
pub async fn apply_approved(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &Locked,
    requester: &Actor,
) -> AppResult<(Value, Effects)> {
    let environment_id = locked.environment()?;
    let approved = Some(json!({ "approval_id": locked.id, "requested_by": requester }));
    match locked.action {
        ApprovalAction::AddonAdd => {
            let new = open::<Wish>(state, locked)?.again(state).await?;
            let (id, effects) = create(conn, state, audit, environment_id, new, approved).await?;
            Ok((json!({ "addon_id": id }), effects))
        }
        ApprovalAction::AddonChange => {
            let change: Change = open(state, locked)?;
            let effects = if change.recover {
                bring_back(conn, state, audit, locked.project()?, approved).await?
            } else {
                apply(conn, state, audit, environment_id, change, approved).await?
            };
            Ok((json!({ "applied": true }), effects))
        }
        ApprovalAction::AddonRemove => {
            let effects = take_away(conn, state, audit, locked.project()?, approved).await?;
            Ok((json!({ "applied": true }), effects))
        }
        _ => Err(AppError::internal("not about an add-on")),
    }
}
