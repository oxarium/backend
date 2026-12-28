//! Deployments that build what a compose file of the project's repository lists (apps.md "A compose file in a
//! repository"): what somebody says about the file, what its build is told, and what becomes of what the build finds.
//!
//! The file and what lies beside it come with the build (`compose.json`). From then on it is an app like every other
//! ([`crate::service::apps`]), some of whose images the build has made.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use http::StatusCode;
use oxa_compose::{Plan, Repository, Wrong};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::apps::containers::of_its_own;
use crate::apps::images::{Images, Made, MadeImage};
use crate::apps::repository::{self, Choice, Chosen, Counts, Given, Wish};
use crate::apps::source::{self, Draft, Source, SourceImage};
use crate::apps::views::Space;
use crate::compute::builds::{compose_file, show};
use crate::compute::controller::has_run_before;
use crate::compute::model::{DeploymentNeeds, NeededVariable, SourceInput};
use crate::compute::{config, spec};
use crate::domain::EnvironmentKind;
use crate::effects::Effects;
use crate::error::{AppError, AppFinding, AppResult, ErrorCode, FieldError};
use crate::repo;
use crate::repo::apps::AppRow;
use crate::repo::audit::Resource;
use crate::repo::builds::{BuildRow, InstanceBuild};
use crate::repo::compute::{DeploymentRow, EnvRow};
use crate::service::apps::{
    Disks, Examined, Origin, Said, Wanted, changed_meanwhile, deploy, ensure_alone, examine, has_changed, known,
    known_in, said, settings_text, space,
};
use crate::service::deployments::{Built, is_image};
use crate::service::{AuditCtx, app_databases, variables};
use crate::state::AppState;

/// Which services start hangs on it, and so what is built.
const PROFILES: &str = "COMPOSE_PROFILES";
/// So often a finished build is fitted in when somebody else changes its project at the same time.
const TRIES: usize = 3;

fn conflict(detail: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::Conflict, detail)
}

// ------------------------------------------------------------------ what somebody says about it

/// What whoever wants a deployment says about the compose file of its repository.
#[derive(Default)]
pub struct Asked {
    file: Option<String>,
    settings: Option<String>,
    said: Said,
}

impl Asked {
    /// `built`: the source is a repository or an archive of one. Another one has no such file.
    pub fn read(source: &mut SourceInput, built: bool, errors: &mut Vec<FieldError>) -> Self {
        let file = source.compose_file.take();
        if !built {
            if file.is_some() {
                errors.push(FieldError::new("source.compose_file", "not_allowed"));
            }
            return Self::default();
        }
        if file.as_deref().is_some_and(|file| !repository::is_path(file)) {
            errors.push(FieldError::new("source.compose_file", "invalid_format"));
        }
        let settings = settings_text(source.settings.take(), "source.", errors);
        Self { file, settings, said: said(source.values.take(), source.managed.take(), errors) }
    }

    pub fn is_empty(&self) -> bool {
        self.file.is_none() && self.settings.is_none() && self.said.managed.is_empty() && !self.has_values()
    }

    pub fn has_values(&self) -> bool {
        !self.said.values.is_empty()
    }
}

/// A preview would need disks and databases of its own for the whole file.
pub(super) fn no_previews(file: &str) -> AppError {
    conflict(format!("This project runs `{file}` of its repository, and such a project has no previews yet."))
}

/// What has been said about this file of a project's repository, as it counts for `token`. None: the project does not
/// run it, and this token does not want that either.
pub async fn counts(
    db: impl PgExecutor<'_>,
    state: &AppState,
    project_id: Uuid,
    file: &str,
    token: Option<Uuid>,
) -> AppResult<Option<Counts>> {
    let Some(row) = repo::apps::project_compose(db, project_id).await? else { return Ok(None) };
    Ok(Chosen::open(&state.keyring, project_id, &row)?.counts(token, &row.file, file))
}

/// Why a project cannot run a compose file of its repository: that needs a project of its own. Apps of the repository
/// that were chosen before and have never run give their place to it.
async fn in_the_way(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    env: &EnvRow,
    app: Option<&AppRow>,
    file: &str,
) -> AppResult<Option<AppError>> {
    if let Some(app) = app {
        let what = if app.slug.is_some() { "is an app of the catalogue" } else { "runs a compose file of its own" };
        return Ok(Some(conflict(format!("This project {what}. `{file}` needs another project."))));
    }
    if let Err(why) = ensure_alone(&mut *conn, env.project_id).await {
        return Ok(Some(why));
    }
    for (id, name) in repo::compute::delete_unused_services(&mut *conn, env.project_id).await? {
        let event = audit
            .event(Some(env.workspace_id), "service.deleted")
            .resource(Resource::new("service", id, &name))
            .project(env.project_id)
            .meta(json!({ "for": file }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    if repo::compute::services_of_project(&mut *conn, env.project_id).await?.is_empty() {
        return Ok(None);
    }
    let detail = format!("This project has services of its own. `{file}` needs another project.");
    Ok(Some(conflict(detail)))
}

/// Which compose file of its repository a deployment builds, and what counts for that from now on. None: the services
/// of the project's code. `takes_back`: its caller wants those. The caller holds the environment.
pub async fn settle(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    asked: Asked,
    takes_back: bool,
    by_token: bool,
) -> AppResult<Option<String>> {
    if asked.is_empty() && repo::apps::compose_file_of(&mut *conn, env.project_id).await?.is_none() {
        return Ok(None);
    }
    repo::projects::lock(&mut *conn, env.project_id).await?.ok_or_else(AppError::not_found)?;
    let row = repo::apps::project_compose(&mut *conn, env.project_id).await?;
    let app = repo::apps::app(&mut *conn, env.project_id).await?;
    if takes_back {
        if let (Some(row), Some(_)) = (&row, &app) {
            let detail =
                format!("This project runs `{}`. Other apps of its repository need another project.", row.file);
            return Err(conflict(detail));
        }
        // It goes when the project keeps them ([`crate::compute::choice::keep`]).
        return Ok(None);
    }
    let before = match row {
        Some(row) => Some((Chosen::open(&state.keyring, env.project_id, &row)?, row.file)),
        None => None,
    };
    let token = audit.actor.id.filter(|_| by_token);
    let Asked { file, settings, said } = asked;
    let other = || before.as_ref()?.0.wishes.get(&token?)?.file.clone();
    let Some(file) = file.or_else(other).or_else(|| before.as_ref().map(|(_, file)| file.clone())) else {
        return Err(AppError::field("source.compose_file", "required"));
    };
    if env.kind != EnvironmentKind::Production {
        return Err(no_previews(&file));
    }
    if before.is_none()
        && let Some(why) = in_the_way(&mut *conn, audit, env, app.as_ref(), &file).await?
    {
        return Err(why);
    }
    if let Some(text) = &settings {
        let (_, wrong) = source::settings(Some(text), false);
        if let Some(first) = wrong.first() {
            let detail = first.to_string();
            let findings = wrong.into_iter().map(AppFinding::from).collect();
            return Err(AppError::compose(ErrorCode::ComposeNotSupported, detail, findings));
        }
    }
    let choice = Choice { settings, managed: said.managed };
    let (mut now, mut runs) = before.clone().unwrap_or_else(|| (Chosen::default(), file.clone()));
    let mut refused = Vec::new();
    if let Some(token) = token {
        // It waits for a person's yes, which comes after the build.
        let there = repo::variables::keys(&mut *conn, env.id).await?;
        let wish = now.wishes.entry(token).or_default();
        let other = Some(&file).filter(|file| **file != runs).cloned();
        if wish.file != other {
            (wish.file, wish.choice) = (other, Choice::default());
        }
        wish.choice.take(&choice);
        for (name, value) in &said.values {
            let build = wish.values.get(name).is_some_and(|before| before.build);
            wish.values.insert(name.clone(), Given { value: value.to_string(), build });
        }
        refused.extend(said.values.keys().filter(|name| there.contains_key(*name)).cloned());
        // A person has said yes to these.
        for wish in now.wishes.values_mut() {
            wish.values.retain(|name, _| !there.contains_key(name));
        }
        now.wishes.retain(|_, wish| *wish != Wish::default());
    } else {
        if runs != file {
            (now, runs) = (Chosen::default(), file.clone());
        }
        now.choice.take(&choice);
        for (name, value) in &said.values {
            if !variables::put(conn, state, audit, env, name, value).await? {
                refused.push(name.clone());
            }
        }
    }
    if !refused.is_empty() {
        let refused = refused.iter().map(|name| FieldError::new(format!("values.{name}"), "not_allowed"));
        return Err(AppError::validation(refused.collect()));
    }
    if before.as_ref().is_none_or(|(chosen, file)| (chosen, file) != (&now, &runs)) {
        put(conn, state, env.project_id, &runs, &now).await?;
    }
    Ok(Some(file))
}

/// A person has said yes to a deployment of an API token: how that one wanted `file` to run is how the project runs it
/// from now on. A second time nothing happens. The caller holds the environment.
pub async fn agreed(
    conn: &mut PgConnection,
    state: &AppState,
    d: &DeploymentRow,
    file: &str,
    wish: &Choice,
) -> AppResult<()> {
    let Some((token, runs, mut chosen)) = wished(&mut *conn, state, d).await? else { return Ok(()) };
    if runs != file {
        chosen = Chosen::default();
    } else if chosen.wishes.get(&token).is_some_and(|now| now.choice == *wish) {
        // Otherwise it has said more since.
        chosen.wishes.remove(&token);
    }
    chosen.choice.take(wish);
    put(conn, state, d.project_id, file, &chosen).await
}

/// A person has said no to it: nothing stays of what the token wanted. The caller holds the environment.
pub async fn refused(conn: &mut PgConnection, state: &AppState, d: &DeploymentRow) -> AppResult<()> {
    let Some((token, runs, mut chosen)) = wished(&mut *conn, state, d).await? else { return Ok(()) };
    chosen.wishes.remove(&token);
    put(conn, state, d.project_id, &runs, &chosen).await
}

/// What a yes to a deployment is for beside its images, in words: the commands that run before its services start, and
/// how the file runs from then on when an API token wants something else. Names of values, and none of the values.
pub async fn in_words(conn: &mut PgConnection, state: &AppState, d: &DeploymentRow) -> AppResult<Vec<String>> {
    let Some(row) = repo::apps::source_of(&mut *conn, d.id).await? else { return Ok(Vec::new()) };
    let source = Source::open(&state.keyring, &row)?;
    let mut said = Vec::new();
    if !has_run_before(&mut *conn, d).await? {
        let sealed = repo::compute::sealed_variables(&mut *conn, d.environment_id).await?;
        let kept = spec::open_variables(state, d.environment_id, sealed)?;
        let given = source.pending.iter().map(|(name, value)| (name.clone(), value.as_str().into()));
        let kept = kept.into_iter().map(|(name, value)| (name, value.into())).chain(given).collect();
        let draft = Draft { kept, ..source.draft(row.slug.is_some()).0 };
        let release = draft.plan().map(|plan| plan.release).unwrap_or_default();
        said.extend(release.iter().map(|one| format!("runs `{}` before {} starts", one.command, one.service)));
    }
    if !of_its_own(d) {
        return Ok(said);
    }
    let mut with = Vec::new();
    let runs = repo::apps::compose_file_of(&mut *conn, d.project_id).await?;
    if let (Some(repository), Some(runs)) = (&source.repository, runs)
        && repository.file != runs
    {
        with.push(format!("{} in place of {runs}", repository.file));
    }
    if let Some(wish) = &source.wish {
        with.extend(wish.settings.iter().flat_map(|settings| settings_in_words(settings)));
        let place = |ours: bool| if ours { "the server's Postgres" } else { "a container of its own" };
        with.extend(wish.managed.iter().map(|(service, ours)| format!("{service} in {}", place(*ours))));
    }
    if !source.pending.is_empty() {
        let names: Vec<&str> = source.pending.keys().map(String::as_str).collect();
        with.push(format!("values for {}", names.join(", ")));
    }
    if !with.is_empty() {
        said.push(format!("from now on with {}", with.join(", ")));
    }
    Ok(said)
}

/// What settings change. Of those that only tell something the names are enough, and there may be a password in them.
fn settings_in_words(settings: &str) -> Vec<String> {
    let Ok(Value::Object(all)) = serde_json::from_str(settings) else { return Vec::new() };
    let mut said = Vec::new();
    if let Some(web) = all.get("web").and_then(Value::as_array) {
        let of = |web: &Value| Some(format!("{} (port {})", web["service"].as_str()?, web["port"]));
        let web: Vec<String> = web.iter().filter_map(of).collect();
        let none = web.is_empty();
        said.push(if none { "no address".to_owned() } else { format!("an address for {}", web.join(" and ")) });
    }
    said.extend(all.get("memory").map(|memory| format!("{memory} MiB of memory")));
    if all.get("release").and_then(Value::as_object).is_some_and(|commands| commands.is_empty()) {
        said.push("nothing that runs before its services start".to_owned());
    }
    let told = |key: &&str| !matches!(*key, "$schema" | "web" | "memory" | "release");
    let names: Vec<&str> = all.keys().map(String::as_str).filter(told).collect();
    if !names.is_empty() {
        said.push(format!("settings for {}", names.join(" and ")));
    }
    said
}

/// The token that asked for a deployment, the file that its project runs, and what has been said about that. None: this
/// token wants nothing.
async fn wished(
    conn: &mut PgConnection,
    state: &AppState,
    d: &DeploymentRow,
) -> AppResult<Option<(Uuid, String, Chosen)>> {
    let Some(token) = d.created_by_id.filter(|_| d.created_by_type == "token") else { return Ok(None) };
    repo::projects::lock(&mut *conn, d.project_id).await?.ok_or_else(AppError::not_found)?;
    let Some(row) = repo::apps::project_compose(&mut *conn, d.project_id).await? else { return Ok(None) };
    let chosen = Chosen::open(&state.keyring, d.project_id, &row)?;
    Ok(chosen.wishes.contains_key(&token).then_some((token, row.file, chosen)))
}

async fn put(
    conn: &mut PgConnection,
    state: &AppState,
    project_id: Uuid,
    file: &str,
    chosen: &Chosen,
) -> AppResult<()> {
    let sealed = chosen.seal(&state.keyring, project_id)?;
    repo::apps::put_project_compose(&mut *conn, project_id, file, &sealed).await?;
    Ok(())
}

// ------------------------------------------------------------------ its build

/// What the spec of a build says about its compose file beside the name: the settings that lie over those of the
/// repository, what the token that asked for it gave, and which profiles are on, whether builds see that name or not.
pub async fn add_said(state: &AppState, b: &InstanceBuild, build: &mut Value) -> AppResult<()> {
    let file = build["compose"]["file"].as_str().unwrap_or_default().to_owned();
    let counts = counts(&state.db, state, b.project_id, &file, b.token_id).await?.unwrap_or_default();
    build["compose"]["settings"] = json!(counts.choice.settings);
    let listed = build["build_env_unseen"].as_array().into_iter().flatten().filter_map(Value::as_str);
    let mut unseen: BTreeSet<String> = listed.map(str::to_owned).collect();
    for (name, given) in &counts.wish.values {
        // A variable goes before it.
        if unseen.contains(name) || build["build_env"].get(name).is_some() {
            continue;
        }
        if given.build || name == PROFILES {
            build["build_env"][name] = json!(given.value);
        } else {
            unseen.insert(name.clone());
        }
    }
    let mut sealed = repo::compute::sealed_variables(&state.db, b.environment_id).await?;
    sealed.retain(|(name, ..)| name == PROFILES);
    if let Some((_, profiles)) = spec::open_variables(state, b.environment_id, sealed)?.into_iter().next() {
        unseen.remove(PROFILES);
        build["build_env"][PROFILES] = json!(profiles);
    }
    build["build_env_unseen"] = json!(unseen);
    Ok(())
}

/// The repository has a compose file that is set up for Oxarium (an `oxarium.json` lies beside it): it is what its
/// project runs, without a question. `false`: something is in the way, and nothing has changed.
pub async fn take(conn: &mut PgConnection, state: &AppState, b: &BuildRow, file: &str) -> AppResult<bool> {
    let Some(env) = repo::compute::environment(&mut *conn, b.environment_id).await? else { return Ok(false) };
    if env.kind != EnvironmentKind::Production || !crate::apps::on(&state.config) {
        return Ok(false);
    }
    repo::projects::lock(&mut *conn, b.project_id).await?.ok_or_else(AppError::not_found)?;
    let app = repo::apps::app(&mut *conn, b.project_id).await?;
    let others = repo::apps::compose_file_of(&mut *conn, b.project_id).await?;
    if others.is_some() || in_the_way(&mut *conn, &AuditCtx::system(), &env, app.as_ref(), file).await?.is_some() {
        return Ok(false);
    }
    put(conn, state, b.project_id, file, &Chosen::default()).await?;
    repo::builds::set_compose_file(&mut *conn, b.deployment_id, file).await?;
    Ok(true)
}

/// A build's compose file as its builder has read it.
struct Read {
    file: String,
    /// What the token that asked for the build wants.
    wish: Wish,
    draft: Draft,
    /// The names in `draft.hidden` that stand in what is built.
    open: BTreeSet<String>,
    plan: Plan,
}

/// None: nobody can make a plan of it. The build has said why.
async fn read(conn: &mut PgConnection, state: &AppState, b: &BuildRow, found: &str) -> AppResult<Option<Read>> {
    let Ok(found) = repository::read(found) else {
        tracing::warn!(deployment = %b.deployment_id, "the compose file of a build cannot be read");
        return Ok(None);
    };
    let env = repo::environments::inside(&mut *conn, b.environment_id).await?.ok_or_else(AppError::not_found)?;
    let mut known = known_in(&mut *conn, state, &env, false).await?;
    let counts = counts(&mut *conn, state, b.project_id, &found.file, b.token_id).await?;
    let Counts { choice, wish } = counts.unwrap_or_default();
    known.gave(&wish);
    let shown = repo::variables::for_a_build(&mut *conn, b.environment_id).await?;
    let mut hidden: BTreeSet<String> =
        shown.into_iter().filter(|variable| variable.value_sealed.is_none()).map(|variable| variable.key).collect();
    hidden.extend(known.own.iter().filter(|(_, build)| !**build).map(|(name, _)| name.clone()));
    hidden.remove(PROFILES);
    let file = found.file.clone();
    let mut draft = Draft {
        compose: found.compose.clone(),
        settings: source::settings(choice.over(found.settings.as_deref()).as_deref(), false).0,
        kept: known.kept,
        managed: choice.managed_beside(&known.placed),
        placed: known.placed,
        databases: app_databases::available(state),
        names: known.names,
        repository: Some(Arc::new(found)),
        ..Draft::default()
    };
    let whole = std::mem::take(&mut draft.kept);
    draft.kept =
        whole.iter().filter(|(name, _)| !hidden.contains(*name)).map(|(n, v)| (n.clone(), v.clone())).collect();
    draft.hidden = hidden;
    let Ok(plan) = draft.plan() else { return Ok(None) };
    let open = plan.services.iter().filter_map(|service| service.build.as_ref()).flat_map(|build| build.open.clone());
    Ok(Some(Read { file, wish, open: open.collect(), plan, draft: Draft { kept: whole, ..draft } }))
}

/// A build has ended before it began, because it does not see names that stand in what it builds. Those become
/// visible for builds, as they do with the `build_env` of an `oxarium.toml`, and passwords that Oxarium makes are made
/// now. `false`: nothing of that is new. Who has to wait for a yes shows a build nothing more before that one, only
/// what it gave itself.
pub async fn open(conn: &mut PgConnection, state: &AppState, b: &BuildRow, found: &str) -> AppResult<bool> {
    let Some(Read { file, mut wish, open, plan, .. }) = read(&mut *conn, state, b, found).await? else {
        return Ok(false);
    };
    let env = repo::compute::environment(&mut *conn, b.environment_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::system();
    let (mut any, mut own, mut names) = (false, false, Vec::new());
    for name in open {
        if let Some((_, secret)) = plan.make.iter().find(|(made, _)| *made == name) {
            any |= variables::make(&mut *conn, state, &audit, &env, &name, &source::made(*secret)?).await?;
            names.push(name);
        } else if let Some(given) = wish.values.get_mut(&name) {
            own |= !std::mem::replace(&mut given.build, true);
        } else if !b.needs_approval {
            names.push(name);
        }
    }
    if own && let Some(token) = b.token_id {
        repo::projects::lock(&mut *conn, b.project_id).await?.ok_or_else(AppError::not_found)?;
        if let Some(row) = repo::apps::project_compose(&mut *conn, b.project_id).await? {
            let mut chosen = Chosen::open(&state.keyring, b.project_id, &row)?;
            chosen.wishes.insert(token, wish);
            put(&mut *conn, state, b.project_id, &row.file, &chosen).await?;
        }
    }
    Ok(!names.is_empty() && show(&mut *conn, b, &names, &file).await? || any || own)
}

/// A build with a compose file has failed. What it has found stays until the next one ends, so that somebody can say
/// what is missing in it. That is the answer, once the project runs this file.
pub async fn found(conn: &mut PgConnection, state: &AppState, b: &BuildRow, found: &str) -> AppResult<DeploymentNeeds> {
    let sealed = repository::seal_found(&state.keyring, b.deployment_id, found)?;
    repo::apps::put_found(&mut *conn, b.environment_id, b.deployment_id, &sealed).await?;
    let mut needs = DeploymentNeeds::default();
    if compose_file(&b.source).is_none() {
        return Ok(needs);
    }
    let Some(Read { open, wish, mut draft, .. }) = read(&mut *conn, state, b, found).await? else {
        return Ok(needs);
    };
    // The next build of the same token sees what it gave.
    let is_open = |name: &String| draft.hidden.contains(name) && !wish.values.contains_key(name);
    needs.build = open.into_iter().filter(is_open).collect();
    draft.hidden.clear();
    if let Ok(plan) = draft.plan() {
        let missing = plan.wrong.into_iter().filter(|(_, wrong)| *wrong == Wrong::Missing);
        needs.variables = missing.map(|(key, _)| NeededVariable { key, example: String::new() }).collect();
    }
    Ok(needs)
}

// ------------------------------------------------------------------ what it has made

/// `status_message` and `status_detail` of a deployment that fails.
type Failure = (&'static str, String);

/// A build has ended well: its deployment gets what the file starts, with the images that the build has made and those
/// of others. `Some`: why it fails instead. Err: nothing has happened, and another try may go well.
pub async fn release(state: &AppState, b: &BuildRow, built: Built) -> AppResult<Option<Failure>> {
    let Some(found) = built.compose.as_deref().and_then(|text| repository::read(text).ok()) else {
        return Ok(Some(("build_failed", "the build has left no compose file behind that can be read".to_owned())));
    };
    let found = Arc::new(found);
    let Some(row) = repo::compute::deployment(&state.db, b.deployment_id).await? else { return Ok(None) };
    let env = repo::compute::environment(&state.db, b.environment_id).await?.ok_or_else(AppError::not_found)?;
    let made = match made(state, b, &env, &found, built) {
        Ok(made) => made,
        Err(detail) => return Ok(Some(("build_failed", detail))),
    };
    for _ in 0..TRIES {
        match fit_in(state, b, &row, &found, made.clone()).await {
            Err(err) if has_changed(&err) => {}
            Err(err) if err.status().is_client_error() && err.status() != StatusCode::TOO_MANY_REQUESTS => {
                let detail = err.detail().unwrap_or("The compose file cannot be deployed.").to_owned();
                return Ok(Some(("config_invalid", detail)));
            }
            answer => return answer,
        }
    }
    Err(changed_meanwhile())
}

/// The images of a build as servers pull them. Err: what is wrong with its report.
fn made(state: &AppState, b: &BuildRow, env: &EnvRow, found: &Repository, built: Built) -> Result<Made, String> {
    let registry = state.config.compute.registry_host.as_deref().unwrap_or_default();
    let mut images = BTreeMap::new();
    for service in built.services {
        let image = format!("{registry}/{}/{}@{}", env.project_ref, service.name, service.digest);
        if !config::is_service_name(&service.name) || !is_image(&image) {
            return Err("the build's report names an image that cannot be".to_owned());
        }
        let of_it = found.builds.values().find(|build| build.image == service.name);
        let config = of_it.and_then(|build| build.config.as_ref()).map(source::config_of_image).unwrap_or_default();
        let bytes = service.image_bytes.unwrap_or_default();
        let image = SourceImage { text: String::new(), image, bytes, config };
        images.insert(service.name, MadeImage { image, duration_ms: service.duration_ms });
    }
    Ok(Made { deployment_id: b.deployment_id, location: built.location, images })
}

/// What stands in the way of a file whose images are built, in words for a person.
fn refusal(app: &Examined, file: &str) -> Option<Failure> {
    let why = app.refuse(&Space::default()).err()?;
    let missing: Vec<&str> = app.plan.wrong.iter().map(|(name, _)| name.as_str()).collect();
    let detail = match why.code() {
        ErrorCode::ValidationFailed if !missing.is_empty() => {
            format!("`{file}` needs a value for {}", missing.join(", "))
        }
        _ => format!("`{file}`: {}", why.detail().unwrap_or("it cannot run here")),
    };
    Some(("config_invalid", detail))
}

/// A service of the file whose image the build should have made and has not, by its name in the file.
fn unmade(app: &Examined) -> Option<&str> {
    let made = app.made.as_ref()?;
    let lacks = |name: &String| !made.images.contains_key(name);
    let service = app.plan.services.iter().find(|service| service.built.as_ref().is_some_and(lacks))?;
    Some(&service.compose_name)
}

async fn fit_in(
    state: &AppState,
    b: &BuildRow,
    row: &DeploymentRow,
    found: &Arc<Repository>,
    made: Made,
) -> AppResult<Option<Failure>> {
    let env = repo::environments::inside(&state.db, b.environment_id).await?.ok_or_else(AppError::not_found)?;
    let by_token = row.created_by_type == "token";
    let Some(counts) = counts(&state.db, state, b.project_id, &found.file, b.token_id).await? else {
        return Ok(Some(("config_invalid", format!("the project does not run `{}` any more", found.file))));
    };
    let mut known = known(state, &env, by_token).await?;
    known.gave(&counts.wish);
    let older = known.source.as_ref().map(Source::images_of_others).unwrap_or_default();
    // A push is about the code. Whoever asks for a deployment wants what the names of the images mean today.
    let same = if row.created_by_type == "system" { older.clone() } else { Images::new() };
    let origin = Origin {
        compose: found.compose.clone(),
        settings: counts.choice.over(found.settings.as_deref()),
        images: same,
        older,
        repository: Some(Arc::clone(found)),
        made: Some(made),
        ..Origin::default()
    };
    let said = Said { managed: counts.choice.managed_beside(&known.placed), ..Said::default() };
    let update = known.newest.is_some();
    // Nobody waits for an answer: the project itself pays for the questions to registries.
    let app = examine(state, Some(b.project_id), origin, known, said).await?;
    if let Some(failure) = refusal(&app, &found.file) {
        return Ok(Some(failure));
    }
    if let Some(name) = unmade(&app) {
        return Ok(Some(("build_failed", format!("the build has left no image behind for `{name}`"))));
    }
    if let Some(full) = space(state, b.workspace_id, &app.plan, update).await?.error {
        return Ok(Some(("insufficient_capacity", full.message)));
    }

    let mut tx = state.db.begin().await?;
    let Some(env) = repo::compute::lock_environment(&mut tx, b.environment_id).await? else { return Ok(None) };
    repo::projects::lock(&mut tx, env.project_id).await?.ok_or_else(AppError::not_found)?;
    // Canceled, or a newer one has come.
    if repo::compute::lock_building(&mut tx, b.deployment_id).await?.is_none() {
        return Ok(None);
    }
    ensure_alone(&mut *tx, env.project_id).await?;
    if self::counts(&mut *tx, state, env.project_id, &found.file, b.token_id).await?.as_ref() != Some(&counts) {
        return Err(changed_meanwhile());
    }
    // What was said about its disks when somebody asked for it.
    let disks = repo::app_backups::update(&mut *tx, b.deployment_id).await?;
    let disks = disks.map(|said| Disks { without_backup: said.without_backup, empty: said.empty_disks });
    let audit = AuditCtx::new(row.created_by(), None);
    let disks = disks.unwrap_or_default();
    let wanted = Wanted { audit: &audit, by_token, approved: false, git: row.git.clone(), disks };
    deploy(&mut tx, state, &env, &app, wanted).await?;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    Ok(None)
}
