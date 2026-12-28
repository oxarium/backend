//! Apps from docker-compose files (apps.md): what an install would make, the install, the update, and
//! a compose file that is deployed into a project that exists.
//!
//! All of them go one way. The file is planned, its images are looked up, and it is planned again with
//! what they say about themselves ([`examine`]). That takes as long as strangers' registries do, so it
//! is over before the transaction begins that writes everything ([`deploy`]).

use std::collections::BTreeMap;
use std::sync::Arc;

use oxa_compose::{Finding, Plan, Reason, Repository, Wrong};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::apps::catalogue::{self, Entry};
use crate::apps::images::{self, Before, Images, Made};
use crate::apps::repository::{self, Choice, Counts, Wish};
use crate::apps::restores::Lost;
use crate::apps::source::{self, Draft, Source, Values};
use crate::apps::views::{self, AppCheck, Space};
use crate::compute::config::{ServiceConfig, of_a_compose_file};
use crate::compute::model::{MAX_MANAGED, MAX_VALUES, SourceInput, managed, values};
use crate::compute::{ensure_enabled, spec};
use crate::config::Edition;
use crate::db::controller::{ForAnApp, room_for_an_app};
use crate::domain::{EnvironmentKind, Pool, ServiceMaker};
use crate::effects::Effects;
use crate::error::{AppError, AppFinding, AppResult, ErrorCode, FieldError};
use crate::fleet::scheduler::{Placed, Share};
use crate::models::Project;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::repo::apps::AppRow;
use crate::repo::audit::Resource;
use crate::repo::compute::{DeploymentRow, EnvRow};
use crate::repo::environments::EnvironmentRef;
use crate::repo::projects::{ProjectRow, ShownRow};
use crate::service::deployments::{App, AppService, release_app};
use crate::service::projects::{self, project_access};
use crate::service::{AuditCtx, app_builds, app_databases, variables};
use crate::state::AppState;
use crate::validation::{VARIABLE_VALUE_MAX_BYTES, is_variable_key, parse_uuid};

const COMPOSE_MAX: usize = 256 * 1024;
const SETTINGS_MAX: usize = 64 * 1024;
const MIB: i64 = 1 << 20;

// ------------------------------------------------------------------ what a request says

/// An app in the words of a request. Deliberately no `Debug`: people paste passwords into it.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct AppRequest {
    /// An app of the catalogue,
    pub slug: Option<String>,
    /// or somebody's own file with its `oxarium.json`.
    pub compose: Option<String>,
    pub settings: Option<Box<RawValue>>,
    #[serde(deserialize_with = "values")]
    pub values: Option<BTreeMap<String, String>>,
    #[serde(deserialize_with = "managed")]
    pub managed: Option<BTreeMap<String, bool>>,
    /// Of a check: as an update of this project.
    pub project_id: Option<String>,
    /// Of a check: the compose file that the build of this deployment has found.
    pub deployment_id: Option<String>,
    /// Of an install: the project's name.
    pub name: Option<String>,
    /// Of an update: the disks of the app are not backed up first.
    pub without_backup: bool,
    /// Of an update: the disks of the app went with a lost server, and it begins with empty ones.
    pub empty_disks: bool,
}

/// What somebody says about an app beside its file.
#[derive(Default)]
pub(super) struct Said {
    pub values: Values,
    pub managed: BTreeMap<String, bool>,
}

pub(super) fn said(
    values: Option<BTreeMap<String, String>>,
    managed: Option<BTreeMap<String, bool>>,
    errors: &mut Vec<FieldError>,
) -> Said {
    let (values, managed) = (values.unwrap_or_default(), managed.unwrap_or_default());
    if values.len() > MAX_VALUES {
        errors.push(FieldError::new("values", "too_many"));
    }
    if managed.len() > MAX_MANAGED {
        errors.push(FieldError::new("managed", "too_many"));
    }
    for (name, value) in &values {
        // Each one becomes a variable of the project.
        let code = if !is_variable_key(name) || value.contains('\0') {
            "invalid_format"
        } else if value.len() > VARIABLE_VALUE_MAX_BYTES {
            "too_long"
        } else {
            continue;
        };
        errors.push(FieldError::new(format!("values.{name}"), code));
    }
    Said { values: values.into_iter().map(|(name, value)| (name, value.into())).collect(), managed }
}

/// The file of an app, and where it is from.
#[derive(Default)]
pub(super) struct Origin {
    pub compose: String,
    pub settings: Option<String>,
    /// The app of the catalogue and its revision. None: a file of somebody's own.
    pub from: Option<(String, String)>,
    /// The digests that it was tried with, by the images' texts in the file.
    pub tested: BTreeMap<String, String>,
    /// Its images when somebody has looked them up before. These are not asked for again.
    pub images: Images,
    /// Those that run now, for when nobody says what the file means by them today.
    pub older: Images,
    /// What lies beside the file in its repository,
    pub repository: Option<Arc<Repository>>,
    /// and what a build has made of that.
    pub made: Option<Made>,
}

/// An `oxarium.json` as a request has it.
pub(super) fn settings_text(settings: Option<Box<RawValue>>, at: &str, errors: &mut Vec<FieldError>) -> Option<String> {
    let text = String::from(Box::<str>::from(settings?));
    if text.len() > SETTINGS_MAX {
        errors.push(FieldError::new(format!("{at}settings"), "too_long"));
    } else if !text.starts_with('{') {
        errors.push(FieldError::new(format!("{at}settings"), "invalid_type"));
    }
    Some(text)
}

impl Origin {
    pub(super) fn of_catalogue(entry: &Entry) -> Self {
        Self {
            compose: entry.compose.clone(),
            settings: Some(entry.settings.get().to_owned()),
            from: Some((entry.slug.clone(), entry.revision.clone())),
            tested: entry.images.iter().map(|(text, image)| (text.clone(), image.digest.clone())).collect(),
            ..Self::default()
        }
    }

    /// Somebody's own file. `at` is where it stands in the request.
    fn own(compose: String, settings: Option<Box<RawValue>>, at: &str, errors: &mut Vec<FieldError>) -> Self {
        if compose.len() > COMPOSE_MAX {
            errors.push(FieldError::new(format!("{at}compose"), "too_long"));
        }
        Self { compose, settings: settings_text(settings, at, errors), ..Self::default() }
    }

    /// The same file again. An app of the catalogue takes the same images too; the tags of an own
    /// file may mean newer ones by now.
    pub(super) fn again(source: &Source, from: Option<(String, String)>) -> Self {
        let digest = |image: &source::SourceImage| {
            let (_, digest) = image.image.split_once('@')?;
            Some((image.text.clone(), digest.to_owned()))
        };
        let tested = if from.is_some() { source.images.values().filter_map(digest).collect() } else { BTreeMap::new() };
        let (compose, settings) = (source.compose.clone(), source.settings.clone());
        let repository = source.repository.clone().map(Arc::new);
        Self { compose, settings, from, tested, repository, ..Self::default() }
    }
}

// ------------------------------------------------------------------ what is known of a project

/// What an API token reads instead of a variable of production, and what it reads in its place when
/// somebody wants to know whether that makes a difference.
const WITHHELD: &str = "1";
const INSTEAD: &str = "2";
const SEEN_THROUGH: &str = "The file uses this variable of production outside of `environment`, where it can be seen. \
                            An API token cannot do that, a person can";

/// What a project has of an app already. A new one has nothing.
#[derive(Default)]
pub(super) struct Known {
    /// It is added to a project, and called so there ([`crate::service::addons`]).
    pub addon: Option<String>,
    /// The values of its variables are not among them.
    pub withheld: bool,
    /// The source that the next change begins with: another one has come meanwhile if it is not the same.
    pub newest: Option<Uuid>,
    pub source: Option<Source>,
    pub from: Option<(String, String)>,
    /// The names of its services by those in the file.
    pub names: BTreeMap<String, String>,
    /// Its variables, and what an API token gave that is no variable yet.
    pub kept: Values,
    pub pending: Values,
    /// Those of the pending ones that the token which asks has given itself, and whether its builds see them.
    pub own: BTreeMap<String, bool>,
    /// How it wants the file to run.
    pub wish: Choice,
    pub placed: BTreeMap<String, Option<Reason>>,
}

impl Known {
    /// What an API token gave for production, and what no person has said yes to yet. The newest of it comes last.
    pub(super) fn waits(&mut self, pending: &BTreeMap<String, String>) {
        for (name, value) in pending {
            // A variable has gone before it.
            if self.kept.contains_key(name) && !self.pending.contains_key(name) {
                continue;
            }
            let shown = if self.withheld { WITHHELD } else { value.as_str() };
            self.kept.insert(name.clone(), shown.into());
            self.pending.insert(name.clone(), value.as_str().into());
        }
    }

    /// The same of what the token that asks has given itself, for a file of the repository. It knows these values.
    pub(super) fn gave(&mut self, wish: &Wish) {
        self.wish = wish.choice.clone();
        for (name, repository::Given { value, build }) in &wish.values {
            // A variable goes before it.
            if self.kept.contains_key(name) {
                continue;
            }
            self.kept.insert(name.clone(), value.as_str().into());
            self.pending.insert(name.clone(), value.as_str().into());
            self.own.insert(name.clone(), *build);
        }
    }
}

/// The variables of an environment. `withheld`: only that they are there.
pub(super) fn variables_of(
    state: &AppState,
    environment_id: Uuid,
    sealed: Vec<(String, String, Vec<u8>)>,
    withheld: bool,
) -> AppResult<Values> {
    if withheld {
        return Ok(sealed.into_iter().map(|(name, ..)| (name, WITHHELD.into())).collect());
    }
    let variables = spec::open_variables(state, environment_id, sealed)?;
    Ok(variables.into_iter().map(|(name, value)| (name, value.into())).collect())
}

/// `by_token`: an API token reads nothing of production's variables, neither here nor in what a file
/// makes of them. Its deployments there wait for a person's yes, and until then it has seen nothing.
pub(super) async fn known(state: &AppState, env: &EnvironmentRef, by_token: bool) -> AppResult<Known> {
    let mut conn = state.db.acquire().await?;
    let known = known_in(&mut conn, state, env, by_token).await?;
    conn.done();
    Ok(known)
}

/// [`known`] over a connection of the caller's.
pub(super) async fn known_in(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvironmentRef,
    by_token: bool,
) -> AppResult<Known> {
    let withheld = by_token && env.kind == EnvironmentKind::Production;
    let rows = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    let sealed = repo::compute::sealed_variables(&mut *conn, env.id).await?;
    let kept = variables_of(state, env.id, sealed, withheld)?;
    let mut known = Known { withheld, names: source::names_of(&rows), kept, ..Known::default() };
    // The newest one first: where it has put a database counts before what serves now.
    for version in repo::apps::sources_of(&mut *conn, env.id).await? {
        let row = version.source;
        if known.newest == Some(row.id) {
            continue;
        }
        let source = Source::open(&state.keyring, &row)?;
        // Nothing has run of what waits for a yes or got a no, and a token says each time where it wants a database.
        if version.wanted || source.repository.is_none() {
            for (service, reason) in source.placed() {
                known.placed.entry(service).or_insert(reason);
            }
        }
        if known.newest.is_none() {
            // For a file of the repository it waits beside that file ([`Known::gave`]).
            if source.repository.is_none() {
                known.waits(&source.pending);
            }
            (known.newest, known.source) = (Some(row.id), Some(source));
            known.from = row.slug.zip(row.revision);
        }
    }
    Ok(known)
}

// ------------------------------------------------------------------ examining

/// An app with everything that can be said of it before something is made.
pub(super) struct Examined {
    pub draft: Draft,
    pub settings: Option<String>,
    pub from: Option<(String, String)>,
    pub known: Known,
    pub plan: Plan,
    pub images: Images,
    pub made: Option<Made>,
    /// What stands in its way beside what the plan says: its settings, and its images.
    pub wrong: Vec<AppFinding>,
}

/// What Docker Compose itself would refuse.
pub(super) fn invalid(finding: Finding) -> AppError {
    AppError::compose(ErrorCode::ComposeInvalid, finding.to_string(), vec![finding.into()])
}

/// Plans a file, and once more with what its images say about themselves. `person` pays for the
/// questions to strangers' registries. None: nobody asks them, because a transaction is open.
pub(super) async fn examine(
    state: &AppState,
    person: Option<Uuid>,
    origin: Origin,
    mut known: Known,
    said: Said,
) -> AppResult<Examined> {
    let Origin { compose, settings: text, from, tested, mut images, older, repository, made } = origin;
    let (settings, unread) = source::settings(text.as_deref(), from.is_some());
    let mut draft = Draft {
        compose,
        settings,
        catalogue: from.is_some(),
        addon: known.addon.take(),
        kept: std::mem::take(&mut known.kept),
        answers: said.values,
        managed: said.managed,
        placed: std::mem::take(&mut known.placed),
        databases: app_databases::available(state),
        names: std::mem::take(&mut known.names),
        repository,
        ..Draft::default()
    };
    let plan = draft.plan().map_err(invalid)?;
    let mut not_had = Vec::new();
    if !images::all_there(&plan, &images) {
        let before = Before { images: &images, older: &older, tested: &tested };
        let (found, missing) = images::look_up(state, person.ok_or_else(changed_meanwhile)?, &plan, before).await?;
        images.extend(found);
        not_had = missing;
    }
    draft.images = images.iter().map(|(text, image)| (text.clone(), image.known())).collect();
    let plan = draft.plan().map_err(invalid)?;
    let mut wrong: Vec<_> = unread.into_iter().map(AppFinding::from).chain(not_had).collect();
    if known.withheld {
        wrong.extend(seen_through(&mut draft, &plan, &known.own)?);
    }
    Ok(Examined { draft, settings: text, from, known, plan, images, made, wrong })
}

/// The variables of production that a file uses where they are seen: in an image, a port, a size, the
/// name of a disk. An API token could read them there, so its files may not do that. `own`: what it gave itself.
fn seen_through(draft: &mut Draft, plan: &Plan, own: &BTreeMap<String, bool>) -> AppResult<Vec<AppFinding>> {
    let seen = views::seen(plan)?;
    let same = |draft: &Draft| -> AppResult<bool> {
        match draft.plan() {
            Ok(other) => Ok(views::seen(&other)? == seen),
            Err(_) => Ok(false),
        }
    };
    let names: Vec<String> = draft.kept.keys().filter(|name| !own.contains_key(*name)).cloned().collect();
    let kept = draft.kept.clone();
    draft.kept.extend(names.iter().map(|name| (name.clone(), INSTEAD.into())));
    let nothing = same(draft)?;
    draft.kept = kept;
    if nothing {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for name in names {
        draft.kept.insert(name.clone(), INSTEAD.into());
        let differs = !same(draft)?;
        draft.kept.insert(name.clone(), WITHHELD.into());
        if differs {
            found.push(AppFinding {
                service: None,
                key: Some(format!("values.{name}")),
                line: None,
                column: None,
                code: "not_allowed",
                message: SEEN_THROUGH.to_owned(),
            });
        }
    }
    Ok(found)
}

/// What is wrong with an answer, as the code of its field.
pub(super) fn code_of(wrong: Wrong) -> &'static str {
    match wrong {
        Wrong::Missing => "required",
        Wrong::Unfit => "invalid_format",
        Wrong::Unknown => "unknown",
    }
}

/// Whether a finding is about an answer that is missing or does not fit.
fn unanswered(finding: &AppFinding) -> bool {
    finding.code == "needs_answer" && finding.key.as_deref().is_some_and(|key| key.starts_with("values."))
}

impl Examined {
    /// Everything that stands in the way. `space`: what the server has left.
    pub(super) fn errors(&self, space: &Space) -> Vec<AppFinding> {
        let own = self.plan.errors.iter().cloned().map(AppFinding::from);
        self.wrong.iter().cloned().chain(own).chain(space.error.clone()).collect()
    }

    /// Refuses what cannot run: with the same list as the check has, or with the answers that are
    /// missing when there is nothing else.
    pub(super) fn refuse(&self, space: &Space) -> AppResult<()> {
        let errors = self.errors(space);
        if let Some(first) = errors.iter().find(|finding| !unanswered(finding)) {
            let place = first.line.map(|line| format!("Line {line}: ")).unwrap_or_default();
            let more = match errors.len() - 1 {
                0 => String::new(),
                more => format!(" ({more} more)"),
            };
            let detail = format!("{place}{}{more}", first.message);
            return Err(AppError::compose(ErrorCode::ComposeNotSupported, detail, errors));
        }
        let wrong = self.plan.wrong.iter();
        let mut fields: Vec<_> =
            wrong.map(|(name, wrong)| FieldError::new(format!("values.{name}"), code_of(*wrong))).collect();
        for key in errors.into_iter().filter_map(|finding| finding.key) {
            if !fields.iter().any(|field| field.field == key) {
                fields.push(FieldError::new(key, "required"));
            }
        }
        if fields.is_empty() { Ok(()) } else { Err(AppError::validation(fields)) }
    }
}

/// What the servers have left for an app of this workspace. Refused is one that no server could start,
/// because its agent is older than the containers of a compose file.
pub(super) async fn space(state: &AppState, workspace_id: Uuid, plan: &Plan, update: bool) -> AppResult<Space> {
    let mut conn = state.db.acquire().await?;
    // Only the first app with a database needs a new Postgres: the others get theirs in the one that is there. In the
    // cloud another server comes.
    let needs_one = state.config.console.edition == Edition::SelfHost
        && plan.databases.iter().any(|database| database.reason.is_none())
        && repo::app_databases::server_of(&mut *conn, workspace_id).await?.is_none();
    let postgres = needs_one.then_some(&state.config.databases.free);
    let there = room_for_an_app(&mut conn, postgres).await?;
    conn.done();
    // No server is there, or none is ready: a deployment waits for one and says so.
    if there.room.alone_memory <= 0 {
        return Ok(Space::default());
    }
    if !there.room.apps {
        return Err(AppError::conflict(
            ErrorCode::ComputeNotReady,
            "The agent on this server is older than 0.6.0 and cannot start apps. Upgrade Oxarium, then try again.",
        ));
    }
    let mut space = space_in(&there, plan, update);
    space.error = space.error.or(there.full.map(|why| of_the_server("disk_full", why)));
    Ok(space)
}

/// A finding about no line of the file.
fn of_the_server(code: &'static str, message: String) -> AppFinding {
    AppFinding { service: None, key: None, line: None, column: None, code, message }
}

/// `update`: the containers that the app has now make room for the new ones. A Postgres that it needs comes on top.
fn space_in(there: &ForAnApp, plan: &Plan, update: bool) -> Space {
    let ForAnApp { room, postgres, beside, full } = there;
    let share = Share::on(room.pool(Pool::Compute), Placed::App);
    let (mut cpu, mut memory) = (0, 0);
    // What runs before a service starts has the place of that one.
    for service in plan.services.iter().filter(|service| service.before.is_none()) {
        let bytes = i64::try_from(service.memory_bytes).unwrap_or(i64::MAX).min(room.alone_memory);
        let (counted_cpu, counted_memory) = share.count(service.cpu_millis.into(), bytes);
        cpu += counted_cpu;
        memory += counted_memory;
    }
    let free = room.memory.max(0);
    let about = |message: String| of_the_server("too_much_memory", message);
    let then = beside.unwrap_or(*room);
    // So much less the containers have once the Postgres is there. Nothing when it comes to another server.
    let with = if beside.is_some() { room.memory - then.memory } else { *postgres };
    let no_place = beside.is_none() && full.is_none();
    let error = if no_place && (update || memory + with <= room.memory) {
        // That of the server that takes databases, when there are several.
        Some(app_databases::NO_ROOM.to_owned())
    } else if update {
        None
    } else if no_place || memory > then.memory {
        let (needs, free) = ((memory + with + MIB - 1) / MIB, free / MIB);
        Some(if with == 0 {
            format!("The server has no room for this app: it counts {needs} MiB there, and {free} MiB are left")
        } else {
            format!(
                "The server has no room for this app and the Postgres for its database: they count {needs} MiB there, \
                 and {free} MiB are left"
            )
        })
    } else if cpu > then.cpu {
        let containers = plan.services.len() + usize::from(then.cpu < room.cpu);
        Some(format!("The server's CPUs are taken: they have no room for {containers} more containers"))
    } else {
        None
    };
    let needs = plan.memory_bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
    let note = needs.filter(|needs| error.is_none() && *needs > then.memory.max(0)).map(|needs| {
        let (needs, free) = (needs.saturating_add(with) / MIB, free / MIB);
        let it_takes = if with == 0 { "The app takes" } else { "The app and the Postgres for its database take" };
        format!("{it_takes} about {needs} MiB, and the server has {free} MiB left: it may become slow")
    });
    Space { free_bytes: Some(free), error: error.map(about), note: note.map(about) }
}

// ------------------------------------------------------------------ writing

/// What a deployment of an app is made with, beside the app.
pub(super) struct Wanted<'a> {
    pub audit: &'a AuditCtx,
    /// An API token wants it: production waits for a person's yes, its values too.
    pub by_token: bool,
    /// Somebody has said yes to it before.
    pub approved: bool,
    pub git: Option<Value>,
    pub disks: Disks,
}

/// What an update does about the disks of the app.
#[derive(Clone, Copy, Default)]
pub(super) struct Disks {
    /// They are not backed up first.
    pub without_backup: bool,
    /// They went with a lost server, and the app begins with empty ones.
    pub empty: bool,
}

const CHANGED: &str = "The app was changed by somebody else a moment ago. Try again.";

pub(super) fn changed_meanwhile() -> AppError {
    AppError::conflict(ErrorCode::Conflict, CHANGED)
}

/// Whether it is worth another try.
pub(super) fn has_changed(err: &AppError) -> bool {
    err.detail() == Some(CHANGED)
}

/// Writes a deployment of an app: its values, its services, its source. The caller holds the locks of
/// the environment and of the project, and sets the deployment going once this is committed.
pub(super) async fn deploy(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    app: &Examined,
    wanted: Wanted<'_>,
) -> AppResult<DeploymentRow> {
    let audit = wanted.audit;
    let rows = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    let newest = repo::apps::newest_source(&mut *conn, env.id).await?;
    if newest != app.known.newest || source::names_of(&rows) != app.draft.names {
        return Err(changed_meanwhile());
    }
    if rows.iter().any(|row| ServiceConfig::from_stored(&row.config).disks.is_some()) {
        return Err(crate::service::compute::disks_of_the_file());
    }
    // The others are those that somebody made beside the file.
    let in_it = |name: &str| app.plan.services.iter().any(|service| service.name == name);
    let others = rows.iter().filter(|row| !of_a_compose_file(&row.config) && !in_it(&row.name)).count();
    if others + app.plan.services.len() > usize::try_from(repo::compute::MAX_APP_SERVICES).unwrap_or(30) {
        return Err(crate::service::compute::too_many_services(repo::compute::MAX_APP_SERVICES));
    }

    let held = wanted.by_token && env.kind == EnvironmentKind::Production;
    let pending = if held {
        hold(app)?
    } else {
        store(conn, state, audit, env, app).await?;
        BTreeMap::new()
    };

    let mut services = Vec::with_capacity(app.plan.services.len());
    let images = images::by_service(&app.plan, &app.images, app.made.as_ref())?;
    for service in &app.plan.services {
        let (kind, config) = (source::kind_of(service.role), source::config_of(service).to_stored());
        let id = match rows.iter().find(|row| row.name == service.name) {
            Some(row) => {
                repo::compute::update_service(&mut *conn, row.id, ".", &config, &[]).await?;
                row.id
            }
            None => {
                let new = repo::compute::NewService {
                    id: Uuid::now_v7(),
                    project_id: env.project_id,
                    workspace_id: env.workspace_id,
                    name: &service.name,
                    kind,
                    root: ".",
                    config: &config,
                    keys_from_file: &[],
                    made_by: ServiceMaker::Person,
                };
                let row = repo::compute::insert_service(&mut *conn, &new).await?;
                let event = audit
                    .event(Some(env.workspace_id), "service.created")
                    .resource(Resource::new("service", row.id, &row.name))
                    .project(env.project_id)
                    .meta(json!({ "kind": kind, "from": "compose" }));
                repo::audit::insert(&mut *conn, &event).await?;
                row.id
            }
        };
        let image = &images[&service.compose_name];
        let made = service.built.as_ref().and_then(|name| app.made.as_ref()?.images.get(name));
        services.push(AppService {
            id,
            name: service.name.clone(),
            kind,
            image: image.image.clone(),
            image_bytes: image.bytes,
            config,
            built: made.is_some(),
            duration_ms: made.and_then(|made| made.duration_ms),
        });
    }

    let slug = app.from.as_ref().map(|(slug, _)| slug.as_str());
    let name = app.draft.settings.as_ref().and_then(|settings| settings.name.as_deref());
    repo::apps::put_app(&mut *conn, env.project_id, slug, name, &audit.actor).await?;
    let shown = app.known.own.iter().filter(|(name, build)| **build && pending.contains_key(*name));
    let source = Source {
        compose: app.draft.compose.clone(),
        settings: app.settings.clone(),
        repository: app.draft.repository.as_deref().cloned(),
        databases: source::databases(&app.plan, &app.draft.placed),
        images,
        for_builds: shown.map(|(name, _)| name.clone()).collect(),
        pending,
        wish: held.then(|| app.known.wish.clone()).filter(|_| app.draft.repository.is_some()),
    };
    let id = Uuid::now_v7();
    let sealed = source.seal(&state.keyring, id)?;
    let from = app.from.as_ref().map(|(slug, revision)| (slug.as_str(), revision.as_str()));
    let new = repo::apps::NewSource { id, project_id: env.project_id, from, sealed: &sealed };
    repo::apps::insert_source(&mut *conn, &new).await?;
    let lost_disks = if wanted.disks.empty { Lost::BeginEmpty } else { Lost::Refused };
    let Wanted { by_token, approved, git, .. } = wanted;
    let fill = app.made.as_ref().map(|made| (made.deployment_id, made.location.clone()));
    let built = fill.is_some();
    let app = App { source_id: id, services, by_token, approved, lost_disks, git, fill };
    let deployment = release_app(&mut *conn, state, audit, env, app).await?;
    // An app that has never run has nothing yet that anybody could miss.
    if env.kind == EnvironmentKind::Production
        && env.active_deployment_id.is_some()
        // Somebody may have said so when its build was asked for.
        && !(built && repo::app_backups::update(&mut *conn, deployment.id).await?.is_some())
    {
        let Disks { without_backup, empty } = wanted.disks;
        repo::app_backups::insert_update(&mut *conn, deployment.id, without_backup, empty).await?;
    }
    Ok(deployment)
}

/// What becomes variables only when a person has said yes to the deployment. A variable that is there
/// has a way of its own to be changed, where the person sees which one it is.
fn hold(app: &Examined) -> AppResult<BTreeMap<String, String>> {
    let (answers, pending) = (&app.draft.answers, &app.known.pending);
    let fixed: Vec<_> = answers
        .keys()
        .filter(|name| app.draft.kept.contains_key(*name) && !pending.contains_key(*name))
        .map(|name| FieldError::new(format!("values.{name}"), "not_allowed"))
        .collect();
    if !fixed.is_empty() {
        return Err(AppError::validation(fixed));
    }
    let mut held = pending.clone();
    held.extend(app.plan.keep.iter().cloned());
    for (name, value) in &mut held {
        if let Some(answer) = answers.get(name) {
            *value = answer.clone();
        }
    }
    Ok(held.into_iter().map(|(name, value)| (name, value.to_string())).collect())
}

/// Makes variables of what somebody answered, of what the names of the file let guess, and of the
/// passwords that nobody has given.
async fn store(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    app: &Examined,
) -> AppResult<()> {
    for (name, value) in &app.plan.keep {
        if !app.draft.answers.contains_key(name) {
            variables::add(conn, state, audit, env, name, value).await?;
        } else if !variables::put(conn, state, audit, env, name, value).await? {
            return Err(AppError::field(format!("values.{name}"), "not_allowed"));
        }
    }
    for (name, value) in &app.known.pending {
        variables::add(conn, state, audit, env, name, value).await?;
    }
    for (name, secret) in &app.plan.make {
        variables::add(conn, state, audit, env, name, &source::made(*secret)?).await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ the calls

/// Apps are for servers of one's own; the cloud does not know them yet.
pub(super) fn ensure_on(state: &AppState) -> AppResult<()> {
    if state.config.cloud() { Err(AppError::not_found()) } else { ensure_enabled(state) }
}

/// The file that a request means. `of`: the app that the project is already.
async fn origin(
    state: &AppState,
    req: (Option<String>, Option<String>, Option<Box<RawValue>>),
    of: Option<&AppRow>,
    mut errors: Vec<FieldError>,
) -> AppResult<Origin> {
    let of_catalogue = of.and_then(|app| app.slug.as_deref());
    let origin = match req {
        (Some(slug), None, settings) => {
            if settings.is_some() {
                errors.push(FieldError::new("settings", "not_allowed"));
            }
            if of.is_some() && of_catalogue != Some(slug.as_str()) {
                errors.push(FieldError::new("slug", "not_allowed"));
            }
            match catalogue::get(state, &slug).await? {
                // Nobody could open it: it is there for a project (addons.md).
                Some(entry) if of.is_none() && !entry.alone => {
                    errors.push(FieldError::new("slug", "not_allowed"));
                    None
                }
                Some(entry) => Some(Origin::of_catalogue(&entry)),
                None => {
                    errors.push(FieldError::new("slug", "not_found"));
                    None
                }
            }
        }
        (None, Some(compose), settings) => {
            if of_catalogue.is_some() {
                errors.push(FieldError::new("compose", "not_allowed"));
            }
            Some(Origin::own(compose, settings, "", &mut errors))
        }
        (slug, _, _) => {
            errors.push(FieldError::new("compose", if slug.is_some() { "not_allowed" } else { "required" }));
            None
        }
    };
    origin.filter(|_| errors.is_empty()).ok_or_else(|| AppError::validation(errors))
}

/// `POST /v1/workspaces/{id}/apps/check`: what an install would make. It makes nothing.
pub async fn check(state: &AppState, caller: &Caller, workspace_id: Uuid, req: AppRequest) -> AppResult<AppCheck> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    if req.deployment_id.is_some() {
        return check_found(state, caller, &access, req).await;
    }
    let project = match req.project_id.as_deref().map(parse_uuid) {
        None => {
            access.require(Action::ProjectCreate)?;
            None
        }
        Some(None) => return Err(AppError::field("project_id", "invalid_format")),
        Some(Some(id)) => {
            let project = repo::projects::get(&state.db, id).await?;
            let seen = |p: &ProjectRow| p.workspace_id == workspace_id && access.ensure_project_visible(p.id).is_ok();
            let project = project.filter(seen).ok_or_else(|| AppError::field("project_id", "not_found"))?;
            access.require_in_project(Action::DeploymentWrite, project.id)?;
            Some(project)
        }
    };
    ensure_on(state)?;
    let mut errors = Vec::new();
    let said = said(req.values, req.managed, &mut errors);
    let app = match &project {
        Some(project) => repo::apps::app(&state.db, project.id).await?,
        None => None,
    };
    let origin = origin(state, (req.slug, req.compose, req.settings), app.as_ref(), errors).await?;
    let known = match &project {
        Some(project) => known(state, &production(state, project.id).await?, caller.principal.is_token()).await?,
        None => Known::default(),
    };
    let app = examine(state, Some(caller.principal.person()), origin, known, said).await?;
    let space = space(state, workspace_id, &app.plan, project.is_some()).await?;
    let errors = app.errors(&space);
    Ok(views::check(&app.plan, &app.images, &space, errors))
}

/// The check of the compose file that the build of a deployment has found in the project's repository: what the next
/// deployment would make of it.
async fn check_found(state: &AppState, caller: &Caller, access: &Access, req: AppRequest) -> AppResult<AppCheck> {
    let not_there = || AppError::field("deployment_id", "not_found");
    let mut errors = Vec::new();
    let others =
        [("slug", req.slug.is_some()), ("compose", req.compose.is_some()), ("project_id", req.project_id.is_some())];
    for (name, _) in others.into_iter().filter(|(_, given)| *given) {
        errors.push(FieldError::new(name, "not_allowed"));
    }
    let id = req.deployment_id.as_deref().and_then(parse_uuid);
    let id = id.ok_or_else(|| AppError::field("deployment_id", "invalid_format"))?;
    let row = repo::compute::deployment(&state.db, id).await?;
    let seen = |row: &DeploymentRow| {
        row.workspace_id == access.workspace_id && access.ensure_project_visible(row.project_id).is_ok()
    };
    let row = row.filter(seen).ok_or_else(not_there)?;
    access.require_in_project(Action::DeploymentWrite, row.project_id)?;
    ensure_on(state)?;
    let said = said(req.values, req.managed, &mut errors);
    let settings = settings_text(req.settings, "", &mut errors);
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let found = match repo::apps::found(&state.db, id).await? {
        Some(found) => repository::open_found(&state.keyring, id, &found)?,
        // Its build went well, and it is about what came after that.
        None => {
            let source = repo::apps::source_of(&state.db, id).await?.ok_or_else(not_there)?;
            Source::open(&state.keyring, &source)?.repository.ok_or_else(not_there)?
        }
    };
    let env = repo::environments::inside(&state.db, row.environment_id).await?.ok_or_else(not_there)?;
    let by_token = caller.principal.is_token();
    let token = AuditCtx::from_caller(caller).actor.id.filter(|_| by_token);
    let counts = app_builds::counts(&state.db, state, env.project_id, &found.file, token).await?;
    let Counts { mut choice, wish } = counts.unwrap_or_default();
    choice.take(&Choice { settings, managed: said.managed });

    let mut known = known(state, &env, by_token).await?;
    known.gave(&wish);
    let said = Said { values: said.values, managed: choice.managed_beside(&known.placed) };
    let origin = Origin {
        compose: found.compose.clone(),
        settings: choice.over(found.settings.as_deref()),
        older: known.source.as_ref().map(Source::images_of_others).unwrap_or_default(),
        repository: Some(Arc::new(found)),
        ..Origin::default()
    };
    let update = known.newest.is_some();
    let app = examine(state, Some(caller.principal.person()), origin, known, said).await?;
    let space = space(state, env.workspace_id, &app.plan, update).await?;
    let errors = app.errors(&space);
    Ok(views::check(&app.plan, &app.images, &space, errors))
}

async fn production(state: &AppState, project_id: Uuid) -> AppResult<EnvironmentRef> {
    let env = repo::compute::production_environment(&state.db, project_id).await?.ok_or_else(AppError::not_found)?;
    repo::environments::inside(&state.db, env.id).await?.ok_or_else(AppError::not_found)
}

/// A project that was made for an app.
#[derive(Serialize)]
pub struct AppInstalled {
    pub project: Project,
    pub deployment_id: Uuid,
}

/// `POST /v1/workspaces/{id}/apps`.
pub async fn install(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: AppRequest,
) -> AppResult<AppInstalled> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::ProjectCreate)?;
    access.require(Action::DeploymentWrite)?;
    ensure_on(state)?;
    let (name, slug) = projects::name_and_slug(req.name.as_deref())?;
    let mut errors = Vec::new();
    let said = said(req.values, req.managed, &mut errors);
    let origin = origin(state, (req.slug, req.compose, req.settings), None, errors).await?;
    let app = examine(state, Some(caller.principal.person()), origin, Known::default(), said).await?;
    app.refuse(&space(state, workspace_id, &app.plan, false).await?)?;

    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let made = projects::create_in(&mut tx, state, &audit, workspace_id, &name, &slug).await?;
    let env = repo::compute::lock_environment(&mut tx, made.production_id).await?.ok_or_else(AppError::not_found)?;
    let by_token = caller.principal.is_token();
    let wanted = Wanted { audit: &audit, by_token, approved: false, git: None, disks: Disks::default() };
    let deployment = deploy(&mut tx, state, &env, &app, wanted).await?;
    let mut effects = made.effects;
    effects.merge(Effects { attention: vec![env.id], ..Effects::default() });
    effects.commit(state, tx).await?;
    let (app_slug, app_name) = (app.from.map(|(slug, _)| slug), app.draft.settings.and_then(|settings| settings.name));
    let project = ShownRow { project: made.project, is_app: true, app_slug, app_name };
    Ok(AppInstalled { project: projects::shown(state, project).await, deployment_id: deployment.id })
}

/// `POST /v1/projects/{id}/app/update`: the newest revision of the catalogue, a changed file of one's
/// own, or the same again with the variables as they are now.
pub async fn update(state: &AppState, caller: &Caller, project_id: Uuid, req: AppRequest) -> AppResult<Uuid> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DeploymentWrite, project.id)?;
    if req.values.as_ref().is_some_and(|values| !values.is_empty()) {
        access.require_in_project(Action::VariableWrite, project.id)?;
    }
    let app = repo::apps::app(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
    ensure_on(state)?;
    if let Some(file) = repo::apps::compose_file_of(&state.db, project.id).await? {
        let detail = format!(
            "This app runs `{file}` of the project's repository. Change it there and push, or deploy the project again."
        );
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    let mut errors = Vec::new();
    let said = said(req.values, None, &mut errors);
    let env = production(state, project.id).await?;
    let known = known(state, &env, caller.principal.is_token()).await?;
    let of_catalogue = app.slug.as_deref();
    let origin = match req.compose {
        Some(compose) => {
            if of_catalogue.is_some() {
                errors.push(FieldError::new("compose", "not_allowed"));
            }
            Origin::own(compose, req.settings, "", &mut errors)
        }
        None => {
            if req.settings.is_some() {
                let (field, code) =
                    if of_catalogue.is_some() { ("settings", "not_allowed") } else { ("compose", "required") };
                errors.push(FieldError::new(field, code));
            }
            let entry = match of_catalogue {
                Some(slug) => catalogue::get(state, slug).await?,
                None => None,
            };
            match (entry, &known.source) {
                (Some(entry), _) => Origin::of_catalogue(&entry),
                (None, Some(source)) => Origin::again(source, known.from.clone()),
                (None, None) => return Err(AppError::not_found()),
            }
        }
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let app = examine(state, Some(caller.principal.person()), origin, known, said).await?;
    app.refuse(&space(state, project.workspace_id, &app.plan, true).await?)?;
    let disks = Disks { without_backup: req.without_backup, empty: req.empty_disks };
    start(state, caller, env.id, &app, None, disks).await
}

/// Writes a deployment into an environment that exists, and sets it going.
async fn start(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    app: &Examined,
    git: Option<Value>,
    disks: Disks,
) -> AppResult<Uuid> {
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let env = repo::compute::lock_environment(&mut tx, environment_id).await?.ok_or_else(AppError::not_found)?;
    repo::projects::lock(&mut tx, env.project_id).await?.ok_or_else(AppError::not_found)?;
    ensure_alone(&mut *tx, env.project_id).await?;
    let wanted = Wanted { audit: &audit, by_token: caller.principal.is_token(), approved: false, git, disks };
    let deployment = deploy(&mut tx, state, &env, app, wanted).await?;
    Effects { attention: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    Ok(deployment.id)
}

/// A project that is an app has everything in its file, and nothing beside it: one with add-ons does not become one.
pub(super) async fn ensure_alone(db: impl PgExecutor<'_>, project_id: Uuid) -> AppResult<()> {
    if !repo::addons::any(db, project_id).await? {
        return Ok(());
    }
    Err(AppError::conflict(
        ErrorCode::Conflict,
        "This project has add-ons. A compose file needs a project of its own, or put what they do into the file and \
         remove them first.",
    ))
}

/// A compose file in the words of a deployment (`source.type` is `compose`).
pub struct Given {
    origin: Origin,
    said: Said,
}

impl Given {
    pub fn read(source: &mut SourceInput, errors: &mut Vec<FieldError>) -> Self {
        let compose = source.compose.take().unwrap_or_else(|| {
            errors.push(FieldError::new("source.compose", "required"));
            String::new()
        });
        let origin = Origin::own(compose, source.settings.take(), "source.", errors);
        // They belong to a project whose services were made one by one.
        let others = [
            ("images", source.images.is_some()),
            ("config", source.config.is_some()),
            ("migrations", source.migrations.is_some()),
            ("seed", source.seed.is_some()),
        ];
        for (name, _) in others.into_iter().filter(|(_, given)| *given) {
            errors.push(FieldError::new(format!("source.{name}"), "invalid_value"));
        }
        Self { origin, said: said(source.values.take(), source.managed.take(), errors) }
    }
}

/// Deploys it into an environment that exists; the caller may write its deployments.
pub async fn deploy_file(
    state: &AppState,
    caller: &Caller,
    access: &Access,
    env: &EnvironmentRef,
    given: Given,
    git: Option<Value>,
) -> AppResult<Uuid> {
    let Given { origin, said } = given;
    if !said.values.is_empty() {
        access.require_in_project(Action::VariableWrite, env.project_id)?;
    }
    if repo::apps::app(&state.db, env.project_id).await?.is_some_and(|app| app.slug.is_some()) {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "This project is an app of the catalogue and is updated as one. Your own file needs a project of its own.",
        ));
    }
    if let Some(file) = repo::apps::compose_file_of(&state.db, env.project_id).await? {
        let detail = format!("This project runs `{file}` of its repository. Your own file needs a project of its own.");
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    ensure_alone(&state.db, env.project_id).await?;
    let known = known(state, env, caller.principal.is_token()).await?;
    let update = known.newest.is_some();
    let app = examine(state, Some(caller.principal.person()), origin, known, said).await?;
    app.refuse(&space(state, env.workspace_id, &app.plan, update).await?)?;
    start(state, caller, env.id, &app, git, Disks::default()).await
}
