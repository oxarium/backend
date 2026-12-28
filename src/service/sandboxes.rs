//! Sandboxes as somebody asks for them (contract sandboxes.md): who may make one, what it has to look like, and who may
//! do what with it afterwards. What a server gets of one, and what its words mean, is in [`crate::sandboxes`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value, json};
use time::OffsetDateTime;
use tokio::sync::MutexGuard;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::compute::exec::{self, Coming};
use crate::db::tunnel::PER_ACTOR;
use crate::domain::{EnvironmentKind, Scope};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::http::first;
use crate::http::inflight::Slot;
use crate::policy::{Access, Action};
use crate::principal::{Caller, Principal};
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::compute::EnvRow;
use crate::repo::sandboxes::{NewSandbox, Rules, SandboxRow, Server, Wanted, Which};
use crate::sandboxes::images::{self, Image};
use crate::sandboxes::numbers::{
    CPU_MILLIS, CPU_USUAL_MILLIS, DISK_MB, DISK_USUAL_MB, FOLDER, LIFETIME_S, LIFETIME_USUAL_S, MEMORY_MB, MIB, PER_APP,
};
use crate::sandboxes::servers::{self, Full};
use crate::sandboxes::{self, spec};
use crate::service::AuditCtx;
use crate::service::commands::{TOO_LATE, WAIT_S, check_env, whole};
use crate::service::compute::{access_in, compute_access};
use crate::service::sandbox_runs::Runs;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

/// Its variables, and the words that somebody finds it by.
pub(super) const NAMES_MAX: usize = 64;
const LABELS_MAX: usize = 16;
const LABEL_MAX_CHARS: usize = 128;
const FOLDER_MAX_BYTES: usize = 1024;
const IMAGE_MAX_BYTES: usize = 512;
/// So many servers are asked for a place, one after the other: the best one may be full by then.
const TRIES: usize = 3;
/// One that has just ended has its place until its server says that it is gone. So long a call waits for that, and looks
/// so often.
pub(super) const ROOM_WITHIN: Duration = Duration::from_secs(5);
const LOOK_FOR_ROOM: Duration = Duration::from_millis(100);

pub(super) fn names<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, NAMES_MAX)
}

pub(super) fn labels<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, LABELS_MAX)
}

/// `POST …/sandboxes`. Not `Debug`: what `env` says is secret.
#[derive(Default, Deserialize)]
pub struct CreateRequest {
    pub image: Option<String>,
    pub memory_mb: Option<i64>,
    pub cpus: Option<f64>,
    pub disk_mb: Option<i64>,
    pub timeout_s: Option<i64>,
    #[serde(default, deserialize_with = "names")]
    pub env: Option<BTreeMap<String, String>>,
    pub folder: Option<String>,
    pub internet: Option<bool>,
    #[serde(default, deserialize_with = "labels")]
    pub labels: Option<BTreeMap<String, String>>,
    pub wait_s: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ExtendRequest {
    pub timeout_s: Option<i64>,
}

/// Who has made one.
#[derive(Clone, Serialize)]
pub struct Maker {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: Option<Uuid>,
    pub name: String,
}

/// Not `Debug`, as its row.
#[derive(Clone, Serialize)]
pub struct Sandbox {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub image: String,
    pub image_digest: String,
    pub state: String,
    pub end: Option<String>,
    pub detail: Option<String>,
    pub memory_mb: i32,
    pub cpus: Number,
    pub disk_mb: i32,
    pub folder: String,
    pub internet: bool,
    pub labels: Value,
    pub created_by: Maker,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ends_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at: Option<OffsetDateTime>,
}

pub(super) fn view(s: SandboxRow) -> Sandbox {
    Sandbox {
        id: s.id,
        environment_id: s.environment_id,
        image: s.image,
        image_digest: s.image_digest,
        state: s.state,
        end: s.ended_as,
        detail: s.detail,
        memory_mb: s.memory_mb,
        cpus: cpus(s.cpu_millis),
        disk_mb: s.disk_mb,
        folder: s.folder,
        internet: s.internet,
        labels: s.labels,
        created_by: Maker { kind: s.created_by_type, id: s.created_by_id, name: s.created_by_name },
        created_at: s.created_at,
        started_at: s.started_at,
        ends_at: s.ends_at,
        ended_at: s.ended_at,
    }
}

/// Whole processors as a whole number.
fn cpus(millis: i32) -> Number {
    if millis % 1000 == 0 {
        return Number::from(millis / 1000);
    }
    Number::from_f64(f64::from(millis) / 1000.0).unwrap_or_else(|| Number::from(1))
}

// ------------------------------------------------------------------ what one is to be

/// What somebody wants, checked as far as nobody has to be asked. Not `Debug`: what `env` says is secret.
pub(super) struct Asked {
    pub image: Option<String>,
    pub memory_mb: Option<i64>,
    pub cpu_millis: i64,
    pub disk_mb: i64,
    pub lifetime_s: i64,
    pub env: BTreeMap<String, String>,
    pub folder: String,
    pub internet: bool,
    pub labels: Value,
    /// It ends with the call that makes it.
    pub of_one_call: bool,
}

impl Asked {
    /// A sandbox, and how long its caller waits for it to run.
    fn of(request: CreateRequest) -> AppResult<(Self, Duration)> {
        let mut v = Validator::new();
        check_image(&mut v, request.image.as_deref());
        let memory_mb = memory(&mut v, request.memory_mb);
        let cpu_millis = processors(&mut v, request.cpus);
        let disk_mb = whole(&mut v, "disk_mb", request.disk_mb, DISK_MB, DISK_USUAL_MB);
        let lifetime_s = whole(&mut v, "timeout_s", request.timeout_s, LIFETIME_S, LIFETIME_USUAL_S);
        let env = request.env.unwrap_or_default();
        check_env(&mut v, &env, NAMES_MAX);
        let folder = folder(&mut v, request.folder.as_deref());
        let labels = marked(&mut v, request.labels);
        let wait_s = whole(&mut v, "wait_s", request.wait_s, WAIT_S, 20);
        v.finish()?;
        let asked = Self {
            image: request.image,
            memory_mb,
            cpu_millis,
            disk_mb,
            lifetime_s,
            env,
            folder,
            internet: request.internet.unwrap_or(true),
            labels,
            of_one_call: false,
        };
        Ok((asked, Duration::from_secs(wait_s.unsigned_abs())))
    }
}

pub(super) fn check_image(v: &mut Validator, given: Option<&str>) {
    if given.is_some_and(|image| image.len() > IMAGE_MAX_BYTES) {
        v.error("image", "too_long");
    }
}

pub(super) fn memory(v: &mut Validator, given: Option<i64>) -> Option<i64> {
    given.map(|_| whole(v, "memory_mb", given, MEMORY_MB, 0))
}

/// In thousandths.
pub(super) fn processors(v: &mut Validator, given: Option<f64>) -> i64 {
    let Some(given) = given else { return CPU_USUAL_MILLIS };
    #[allow(clippy::cast_possible_truncation)] // what is out of range is refused, and so is what is no number
    let millis = (given * 1000.0).round() as i64;
    if !given.is_finite() || !CPU_MILLIS.contains(&millis) {
        v.error("cpus", "out_of_range");
    }
    millis
}

/// Where commands and paths begin: a whole path, as the one who made the sandbox reads it.
pub(super) fn folder(v: &mut Validator, given: Option<&str>) -> String {
    let Some(given) = given else { return FOLDER.to_owned() };
    if given.len() > FOLDER_MAX_BYTES {
        v.error("folder", "too_long");
    } else if !given.starts_with('/')
        || given.chars().any(char::is_control)
        || given.split('/').any(|part| matches!(part, "." | ".."))
    {
        v.error("folder", "invalid_format");
    }
    let plain = given.trim_end_matches('/');
    if plain.is_empty() { "/".to_owned() } else { plain.to_owned() }
}

fn is_label(name: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 63
        && name.bytes().next().is_some_and(word)
        && name.bytes().all(|b| word(b) || matches!(b, b'_' | b'.' | b'-'))
}

fn is_label_value(value: &str) -> bool {
    value.chars().count() <= LABEL_MAX_CHARS && !value.chars().any(char::is_control)
}

pub(super) fn marked(v: &mut Validator, given: Option<BTreeMap<String, String>>) -> Value {
    let given = given.unwrap_or_default();
    if given.len() > LABELS_MAX {
        v.error("labels", "too_many");
    } else if !given.keys().all(|name| is_label(name)) {
        v.error("labels", "invalid_format");
    } else {
        for name in given.iter().filter(|(_, value)| !is_label_value(value)).map(|(name, _)| name) {
            v.error(&format!("labels.{name}"), "invalid_value");
        }
    }
    given.into_iter().map(|(name, value)| (name, Value::String(value))).collect()
}

// ------------------------------------------------------------------ who may

/// Whoever wants something of sandboxes.
#[derive(Clone)]
pub enum Who {
    /// A person who is signed in, or an API token.
    Caller(Caller),
    /// A project's own code, which has come in at its address.
    App(Arc<App>),
}

/// A project's own code, with the secret key of one of its environments.
pub struct App {
    pub env: EnvRow,
    pub key_id: Uuid,
}

impl Who {
    /// The person or token. Only they have what is no sandbox.
    pub fn caller(&self) -> AppResult<&Caller> {
        match self {
            Self::Caller(caller) => Ok(caller),
            Self::App(_) => Err(AppError::not_found()),
        }
    }

    /// Who they are for the audit log. What a project's own code does is too much for it.
    pub fn audit(&self) -> Option<AuditCtx> {
        match self {
            Self::Caller(caller) => Some(AuditCtx::from_caller(caller)),
            Self::App(_) => None,
        }
    }

    /// Whose files and terminals are counted together, and how many of each there may be at once.
    pub fn share(&self) -> (Uuid, usize) {
        match self {
            Self::Caller(caller) => (caller.actor().id.unwrap_or_default(), PER_ACTOR),
            Self::App(app) => (app.env.project_id, PER_APP),
        }
    }
}

/// The environment that somebody names, or the project's own code's own, if they may do this there, and whether they
/// may have the images that the project has pushed here.
pub(super) async fn environment_of(
    state: &AppState,
    who: &Who,
    named: Option<Uuid>,
    action: Action,
) -> AppResult<(EnvRow, bool)> {
    match (who, named) {
        (Who::Caller(caller), Some(id)) => {
            let (env, access) = compute_access(state, caller, id, None).await?;
            access.require_in_project(action, env.project_id)?;
            let own_images = access.require_in_project(Action::DeploymentWrite, env.project_id).is_ok();
            Ok((env, own_images))
        }
        (Who::App(app), None) => Ok((app.env.clone(), false)),
        _ => Err(AppError::not_found()),
    }
}

/// Who wants one, and where.
pub(super) struct Whose<'a> {
    pub env: &'a EnvRow,
    /// `None`: the project's own code, whose sandboxes are too many for the audit log.
    pub audit: Option<&'a AuditCtx>,
    /// Whether they may have the images that the project has pushed here.
    pub own_images: bool,
}

/// Whether the project has sandboxes for people, or for its own code, now.
pub(crate) fn allowed(rules: Option<Rules>, app: bool) -> AppResult<()> {
    let rules = rules.ok_or_else(AppError::not_found)?;
    let why = match rules.sandboxes.as_str() {
        _ if rules.suspended => return Err(super::admin_console::project_suspended()),
        "off" => "Sandboxes are switched off for this project. An admin can switch them on in its deploy settings.",
        "people" if app => {
            "This project's own code may not make sandboxes. An admin can allow it in the project's deploy settings."
        }
        _ => return Ok(()),
    };
    Err(AppError::forbidden().with_detail(why))
}

/// The servers that sandboxes run on, if there are any and the caller may have one there.
pub(super) async fn offered(state: &AppState, whose: &Whose<'_>) -> AppResult<Vec<Server>> {
    let all = repo::sandboxes::servers(&state.db, None, None).await?;
    servers::offer(&state.config, &all)
        .map_err(|why| AppError::not_supported("sandboxes").with_detail(why.detail()))?;
    allowed(repo::sandboxes::rules(&state.db, whose.env.id).await?, whose.audit.is_none())?;
    Ok(all)
}

pub(super) fn ended(sandbox: &SandboxRow) -> AppError {
    AppError::conflict(ErrorCode::SandboxEnded, why_ended(sandbox))
}

pub(super) fn why_ended(sandbox: &SandboxRow) -> &'static str {
    match sandbox.ended_as.as_deref() {
        Some("time_over") => "The time of this sandbox is over.",
        Some("out_of_memory") => "This sandbox has ended: what ran in it wanted more memory than it had.",
        Some("too_many_processes") => "This sandbox has ended: it had too many processes.",
        Some("failed") => "This sandbox has failed.",
        Some("server_restarted") => "This sandbox has ended with a restart of its server.",
        Some("switched_off") => "This sandbox has ended, because sandboxes were switched off.",
        _ => "This sandbox has ended.",
    }
}

pub(super) fn starting() -> AppError {
    AppError::conflict(ErrorCode::SandboxStarting, "This sandbox does not run yet. Try again in a moment.").after(2)
}

/// A sandbox, and what the caller is where it is.
pub(super) struct Found {
    pub sandbox: SandboxRow,
    pub env: EnvRow,
    /// `None`: the project's own code, which may do everything with what it has made.
    access: Option<Access>,
    own: bool,
}

/// The sandbox, if they may see it. For everybody else it is not there.
async fn found(state: &AppState, who: &Who, id: Uuid) -> AppResult<Found> {
    let caller = match who {
        Who::Caller(caller) => caller,
        Who::App(app) => {
            let sandbox = sandboxes::look(state, id).await?;
            let its = sandbox.filter(|sandbox| sandbox.environment_id == app.env.id && sandbox.is_by(None));
            let sandbox = its.ok_or_else(AppError::not_found)?;
            return Ok(Found { sandbox, env: app.env.clone(), access: None, own: true });
        }
    };
    // Whoever may do nothing with sandboxes hears the same, whether there is this one or not.
    if let Principal::Token(token) = &caller.principal
        && !token.scopes.contains(Scope::SandboxesRun)
    {
        return Err(AppError::forbidden());
    }
    let sandbox = sandboxes::look(state, id).await?.ok_or_else(AppError::not_found)?;
    let own = sandbox.is_by(Some(&caller.actor()));
    if caller.principal.is_token() && !own {
        return Err(AppError::not_found());
    }
    let env = repo::compute::environment(&state.db, sandbox.environment_id).await?.ok_or_else(AppError::not_found)?;
    let access = access_in(state, caller, &env).await?;
    access.require_in_project(Action::SandboxRead, env.project_id)?;
    Ok(Found { sandbox, env, access: Some(access), own })
}

impl Found {
    /// Whether they may do something with it.
    fn admits(&self) -> AppResult<()> {
        let Some(access) = &self.access else { return Ok(()) };
        access.require_in_project(Action::SandboxRun, self.env.project_id)?;
        if !self.own && self.env.kind == EnvironmentKind::Production {
            access.require_in_project(Action::SandboxRunProduction, self.env.project_id)?;
        }
        Ok(())
    }

    /// Notes that somebody goes into one that they have not made, once for each of them.
    pub async fn entered(&self, state: &AppState, audit: Option<&AuditCtx>) -> AppResult<()> {
        let Some(audit) = audit.filter(|_| !self.own) else { return Ok(()) };
        let Some(who) = audit.actor.id else { return Ok(()) };
        let mut tx = state.db.begin().await?;
        if repo::sandboxes::entered(&mut *tx, self.sandbox.id, who).await? {
            let event = audit
                .event(Some(self.env.workspace_id), "sandbox.entered")
                .resource(Resource::new("sandbox", self.sandbox.id, &self.sandbox.image))
                .project(self.env.project_id)
                .meta(json!({
                    "environment_id": self.env.id,
                    "environment_name": self.env.name,
                    "created_by": {
                        "type": self.sandbox.created_by_type,
                        "id": self.sandbox.created_by_id,
                        "name": self.sandbox.created_by_name,
                    },
                }));
            repo::audit::insert(&mut *tx, &event).await?;
            tx.commit().await?;
        }
        Ok(())
    }
}

/// Whether they can see it at all.
pub(super) async fn visible(state: &AppState, who: &Who, id: Uuid) -> AppResult<()> {
    found(state, who, id).await.map(|_| ())
}

/// One that they may go into, for whoever asks that again and again as long as they are in there.
pub(super) async fn admitted(state: &AppState, who: &Who, id: Uuid) -> AppResult<Found> {
    let found = found(state, who, id).await?;
    found.admits()?;
    Ok(found)
}

/// One that they may go into, or might have as long as it lived.
pub(super) async fn reach(state: &AppState, who: &Who, id: Uuid) -> AppResult<Found> {
    let found = admitted(state, who, id).await?;
    state.limits.sandbox_calls.check(&id)?;
    state.limits.sandbox_calls_project.check(&found.env.project_id)?;
    Ok(found)
}

/// One that they may go into: for a command, a terminal, a file, a port or more time. It may be starting still.
pub(super) async fn enter(state: &AppState, who: &Who, id: Uuid) -> AppResult<Found> {
    let found = reach(state, who, id).await?;
    if found.sandbox.state == "ended" { Err(ended(&found.sandbox)) } else { Ok(found) }
}

// ------------------------------------------------------------------ making one

/// Whoever waits for the place of one that has just ended. They stand in a row, and only the first of them looks.
struct Row<'a> {
    state: &'a AppState,
    until: Instant,
    first: Option<MutexGuard<'a, ()>>,
}

impl Row<'_> {
    /// The servers as they are a moment later, when one of them has something free by then. Otherwise there is no room.
    async fn waits(&mut self, full: Full, now: &[Server], image_digest: Option<&str>) -> AppResult<Vec<Server>> {
        let (state, first) = (self.state, &mut self.first);
        let again_in = servers::again_in(full, now);
        let waits = async {
            match first {
                Some(_) => tokio::time::sleep(LOOK_FOR_ROOM).await,
                None => *first = Some(state.compute.next_sandbox.lock().await),
            }
        };
        if again_in > 1 || timeout_at(self.until, waits).await.is_err() {
            return Err(AppError::conflict(ErrorCode::NoRoom, full.detail()).after(again_in));
        }
        Ok(repo::sandboxes::servers(&state.db, None, image_digest).await?)
    }
}

/// Makes one, on the server that has the most room for it: `offered` are those that there are. `begun`: when the call
/// began, and for how long from then on it waits for the place of one that has just ended. `first`: what that server is
/// told to run in it, together with it.
pub(super) async fn make(
    state: &AppState,
    whose: &Whose<'_>,
    asked: &Asked,
    offered: Vec<Server>,
    (begun, patience): (Instant, Duration),
    first: Option<&Runs>,
) -> AppResult<(SandboxRow, Option<Coming>)> {
    let (config, project_id) = (&state.config, whose.env.project_id);
    let (most, usual) = servers::sizes(config, &offered);
    let memory_mb = asked.memory_mb.unwrap_or(usual);
    if memory_mb > most {
        return Err(AppError::validation(vec![FieldError::does_not_fit("memory_mb", "memory", most)]));
    }
    state.limits.sandboxes_project.check(&project_id)?;
    // Where there is no room, nobody is asked for its image.
    let (memory, disk) = (memory_mb * MIB, asked.disk_mb * MIB);
    let (mut row, mut now) = (Row { state, until: begun + patience.min(ROOM_WITHIN), first: None }, offered);
    while let Some(full) = servers::best(config, &now, memory, disk).err() {
        now = row.waits(full, &now, None).await?;
    }
    // Nobody behind it waits for a registry.
    row.first = None;

    let who = images::Whose { project_id, project_ref: &whose.env.project_ref, own_images: whose.own_images };
    let image = images::find(state, &who, asked.image.as_deref()).await?;
    now = repo::sandboxes::servers(&state.db, None, Some(&image.digest)).await?;
    let mut may_load = false;
    loop {
        let full = match servers::best(config, &now, memory, disk) {
            Err(full) => full,
            Ok(best) => {
                if !may_load && best.first().is_some_and(|server| !server.has_image) {
                    state.limits.sandbox_images_project.check(&project_id)?;
                    may_load = true;
                }
                if begun.elapsed() > TOO_LATE {
                    return Err(AppError::overloaded());
                }
                let mut full = Full::Silent;
                for server in best.iter().take(TRIES) {
                    match place(state, whose, asked, &image, (server.id, memory_mb), first).await? {
                        Ok(made) => return Ok(made),
                        Err(why) => full = why,
                    }
                }
                full
            }
        };
        now = row.waits(full, &now, Some(&image.digest)).await?;
    }
}

/// Takes a place on this server, if it has one now.
async fn place(
    state: &AppState,
    whose: &Whose<'_>,
    asked: &Asked,
    image: &Image,
    (node_id, memory_mb): (Uuid, i64),
    first: Option<&Runs>,
) -> AppResult<Result<(SandboxRow, Option<Coming>), Full>> {
    let env = whose.env;
    let small = |number: i64| i32::try_from(number).map_err(AppError::internal);
    let (memory, cpu_millis) = (small(memory_mb)?, small(asked.cpu_millis)?);
    let (disk, lifetime_s) = (small(asked.disk_mb)?, small(asked.lifetime_s)?);
    let id = Uuid::now_v7();
    let secret = spec::seal(state, id, &asked.env)?;

    let mut tx = state.db.begin().await?;
    allowed(repo::sandboxes::hold_rules(&mut tx, env.id).await?, whose.audit.is_none())?;
    crate::platform::prepaid::require_running(&mut *tx, env.workspace_id).await?;
    repo::fleet::lock_nodes(&mut tx, &[node_id]).await?;
    let now = repo::sandboxes::servers(&mut *tx, Some(node_id), None).await?;
    let Some(server) = now.first() else { return Ok(Err(Full::Silent)) };
    if let Err(why) = servers::room(&state.config, server, memory_mb * MIB, asked.disk_mb * MIB) {
        return Ok(Err(why));
    }

    let wanted = spec::Wanted {
        image: &image.pinned,
        folder: &asked.folder,
        memory_mb: memory,
        cpu_millis,
        disk_mb: disk,
        lifetime_s,
        internet: asked.internet,
        env: &asked.env,
    };
    let network = spec::network(&mut tx).await?;
    let built = spec::build(state.config.compute.apps_domain.as_deref(), &network, &wanted);
    let new = NewSandbox {
        id,
        environment_id: env.id,
        node_id,
        by: whose.audit.map(|audit| &audit.actor),
        by_name: whose.audit.map_or(&env.project_name, |audit| &audit.actor.name),
        image: &image.name,
        image_digest: &image.digest,
        memory_mb: memory,
        cpu_millis,
        disk_mb: disk,
        folder: &asked.folder,
        internet: asked.internet,
        labels: &asked.labels,
        lifetime_s,
        of_one_call: asked.of_one_call,
        secret: secret.as_ref(),
        spec: &built,
    };
    let sandbox = repo::sandboxes::insert(&mut tx, &new).await?;
    if let Some(audit) = whose.audit {
        let event = audit
            .event(Some(env.workspace_id), "sandbox.created")
            .resource(Resource::new("sandbox", id, &image.name))
            .project(env.project_id)
            .meta(json!({
                "environment_id": env.id,
                "environment_name": env.name,
                "image": image.name,
                "image_digest": image.digest,
                "memory_mb": memory,
                "cpus": cpus(cpu_millis),
                "disk_mb": disk,
                "timeout_s": lifetime_s,
                "internet": asked.internet,
            }));
        repo::audit::insert(&mut *tx, &event).await?;
    }
    let coming = match first {
        Some(first) => Some(first.put(state, &mut tx, env, &sandbox, whose.audit.map(|audit| &audit.actor)).await?),
        None => None,
    };
    let bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
    Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    Ok(Ok((sandbox, coming)))
}

/// Waits until it runs or has ended, or until `until`.
pub(super) async fn started(state: &AppState, sandbox: SandboxRow, until: Instant, slot: Option<&Slot>) -> SandboxRow {
    let id = sandbox.id;
    exec::news_of(state, id, sandbox, |s| s.state != "starting", || sandboxes::look(state, id), until, slot).await
}

/// `POST /v1/environments/{environment_id}/sandboxes`: makes one and waits a little for it to run. An app names no
/// environment.
pub async fn create(
    state: &AppState,
    who: &Who,
    environment_id: Option<Uuid>,
    request: CreateRequest,
    slot: Option<&Slot>,
) -> AppResult<Sandbox> {
    let begun = Instant::now();
    let (env, own_images) = environment_of(state, who, environment_id, Action::SandboxRun).await?;
    let audit = who.audit();
    let whose = Whose { env: &env, audit: audit.as_ref(), own_images };
    let offered = offered(state, &whose).await?;
    let (asked, wait) = Asked::of(request)?;
    let (sandbox, _) = make(state, &whose, &asked, offered, (begun, wait), None).await?;
    drop(asked);
    Ok(view(started(state, sandbox, begun + wait, slot).await))
}

// ------------------------------------------------------------------ what comes after

/// `GET /v1/environments/{environment_id}/sandboxes`: the newest first. A token sees those that it has made itself, and
/// so does an app.
pub async fn list(
    state: &AppState,
    who: &Who,
    environment_id: Option<Uuid>,
    query: &[(String, String)],
) -> AppResult<Page<Sandbox>> {
    let (env, _) = environment_of(state, who, environment_id, Action::SandboxRead).await?;
    let (page, mut wanted) = asked_for(query)?;
    wanted.made_by = match who {
        Who::Caller(caller) => {
            let actor = caller.actor();
            caller.principal.is_token().then(|| (actor.kind.as_str(), actor.id))
        }
        Who::App(_) => Some(("app", None)),
    };
    let rows = repo::sandboxes::list(&state.db, env.id, &wanted, page.before, page.fetch_limit()).await?;
    let Page { data, next_cursor } = Page::from_rows(rows, page, |s| s.id);
    Ok(Page { data: data.into_iter().map(view).collect(), next_cursor })
}

/// Which page of which sandboxes: `label` may be there more than once, and then all of them have to fit.
fn asked_for(query: &[(String, String)]) -> AppResult<(PageRequest, Wanted)> {
    let last = |name: &str| query.iter().rfind(|(key, _)| key == name).map(|(_, value)| value.as_str());
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, last("limit"), last("cursor"));
    let mut wanted = Wanted::default();
    if let Some(given) = last("state") {
        wanted.state = ["starting", "running", "ended"].into_iter().find(|state| *state == given);
        if wanted.state.is_none() {
            v.error("state", "invalid_value");
        }
    }
    let labels: Vec<&str> = query.iter().filter(|(key, _)| key == "label").map(|(_, value)| value.as_str()).collect();
    if labels.len() > LABELS_MAX {
        v.error("label", "too_many");
    }
    for label in labels.iter().take(LABELS_MAX) {
        match label.split_once(':') {
            Some((name, value)) if is_label(name) && is_label_value(value) => {
                wanted.labels.push(Value::Object(Map::from_iter([(name.to_owned(), json!(value))])));
            }
            _ => v.error("label", "invalid_format"),
        }
    }
    v.finish()?;
    Ok((page, wanted))
}

/// `GET /v1/sandboxes/{sandbox_id}`
pub async fn get(state: &AppState, who: &Who, id: Uuid) -> AppResult<Sandbox> {
    Ok(view(found(state, who, id).await?.sandbox))
}

/// `POST /v1/sandboxes/{sandbox_id}/extend`: more time from now on, up to a day after it has begun to run.
pub async fn extend(state: &AppState, who: &Who, id: Uuid, request: ExtendRequest) -> AppResult<Sandbox> {
    let of = enter(state, who, id).await?;
    let mut v = Validator::new();
    if request.timeout_s.is_none() {
        v.error("timeout_s", "required");
    }
    let timeout_s = whole(&mut v, "timeout_s", request.timeout_s, LIFETIME_S, LIFETIME_USUAL_S);
    v.finish()?;
    if of.sandbox.state == "starting" {
        return Err(starting());
    }
    of.entered(state, who.audit().as_ref()).await?;
    let seconds = i32::try_from(timeout_s).map_err(AppError::internal)?;
    let sandbox = ends_later(state, (id, of.sandbox.node_id), seconds, false).await?;
    // Its time has been over since it was looked at.
    sandbox.map(view).ok_or_else(|| ended(&of.sandbox))
}

/// Gives a sandbox that runs so much time from now on, and not less than it had, but with `exactly`. `None`: it does
/// not run any more, or not yet.
pub(super) async fn ends_later(
    state: &AppState,
    (id, node_id): (Uuid, Uuid),
    seconds: i32,
    exactly: bool,
) -> AppResult<Option<SandboxRow>> {
    let most = i32::try_from(*LIFETIME_S.end()).map_err(AppError::internal)?;
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &[node_id]).await?;
    let Some((sandbox, changed)) = repo::sandboxes::extend(&mut tx, id, seconds, most, exactly).await? else {
        return Ok(None);
    };
    let mut effects = Effects::default();
    if changed {
        effects.bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
    }
    effects.commit(state, tx).await?;
    Ok(Some(sandbox))
}

/// `DELETE /v1/sandboxes/{sandbox_id}`: ends it at once, with everything in it. One that has ended stays as it is.
pub async fn end(state: &AppState, who: &Who, id: Uuid) -> AppResult<()> {
    let of = found(state, who, id).await?;
    of.admits()?;
    if of.sandbox.state == "ended" {
        return Ok(());
    }
    let audit = who.audit();
    let mut tx = state.db.begin().await?;
    let effects = sandboxes::end(&mut tx, Which::One(id), "ended", None, audit.as_ref()).await?;
    effects.commit(state, tx).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each field with what is wrong with it.
    fn fields(error: &AppError) -> Vec<String> {
        let problem: Value = serde_json::from_slice(&error.to_json("")).unwrap_or_default();
        let word = |of: &Value| of.as_str().unwrap_or_default().to_owned();
        let errors = problem["errors"].as_array().cloned().unwrap_or_default();
        errors.iter().map(|e| format!("{}: {}", word(&e["field"]), word(&e["code"]))).collect()
    }

    fn wrong(request: Value) -> Vec<String> {
        let request: CreateRequest = serde_json::from_value(request).unwrap_or_else(|e| panic!("{e}"));
        Asked::of(request).err().map(|e| fields(&e)).unwrap_or_default()
    }

    #[test]
    fn nothing_has_to_be_said_of_one() {
        let (asked, wait) = Asked::of(CreateRequest::default()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((asked.image, asked.memory_mb, asked.cpu_millis), (None, None, 1000));
        assert_eq!((asked.disk_mb, asked.lifetime_s, asked.folder.as_str()), (1024, 900, "/work"));
        assert_eq!((asked.internet, asked.labels, wait), (true, json!({}), Duration::from_secs(20)));
    }

    #[test]
    fn what_is_wrong_is_said_at_once() {
        let least = json!({ "memory_mb": 128, "cpus": 0.25, "disk_mb": 256, "timeout_s": 60, "wait_s": 0 });
        let most = json!({ "memory_mb": 8192, "cpus": 4, "disk_mb": 10240, "timeout_s": 86400, "wait_s": 25 });
        assert_eq!([wrong(least), wrong(most)], [vec![], Vec::<String>::new()]);
        let out = |field: &str| format!("{field}: out_of_range");
        assert_eq!(
            wrong(json!({ "memory_mb": 127, "cpus": 0.2, "disk_mb": 255, "timeout_s": 59, "wait_s": 26 })),
            ["memory_mb", "cpus", "disk_mb", "timeout_s", "wait_s"].map(out)
        );
        assert_eq!(wrong(json!({ "cpus": 1e300 })), [out("cpus")]);
        assert_eq!(wrong(json!({ "cpus": -1 })), [out("cpus")]);
        assert_eq!(wrong(json!({ "image": "a".repeat(513) })), ["image: too_long"]);
        let many = |n: usize| (0..n).map(|i| (format!("K{i}"), json!("v"))).collect::<Map<_, _>>();
        assert!(wrong(json!({ "env": many(64) })).is_empty());
        assert_eq!(wrong(json!({ "env": many(65) })), ["env: too_many"]);
    }

    #[test]
    fn a_folder_is_a_whole_path() {
        let of = |given: &str| {
            let mut v = Validator::new();
            let folder = folder(&mut v, Some(given));
            v.finish().is_ok().then_some(folder)
        };
        for (given, folder) in [("/work", "/work"), ("/srv/app/", "/srv/app"), ("/", "/"), ("/a b/é", "/a b/é")] {
            assert_eq!(of(given).as_deref(), Some(folder), "{given}");
        }
        for given in ["", "work", "/a/../etc", "/./a", "/a\nb", "/a\0b"] {
            assert_eq!(of(given), None, "{given:?}");
        }
        assert!(of(&format!("/{}", "a".repeat(1023))).is_some() && of(&format!("/{}", "a".repeat(1024))).is_none());
    }

    #[test]
    fn labels_are_short_words() {
        assert!(wrong(json!({ "labels": { "user": "42", "a.b_c-d": "", "0": "é".repeat(128) } })).is_empty());
        for name in ["", "User", "-a", ".a", "a b", "a:b", &"a".repeat(64)] {
            assert_eq!(wrong(json!({ "labels": { name: "x" } })), ["labels: invalid_format"], "{name}");
        }
        for value in ["é".repeat(129), "a\0b".to_owned(), "a\nb".to_owned()] {
            assert_eq!(wrong(json!({ "labels": { "user": value } })), ["labels.user: invalid_value"], "{value:?}");
        }
        let many = |n: usize| (0..n).map(|i| (format!("l{i}"), json!("v"))).collect::<Map<_, _>>();
        assert!(wrong(json!({ "labels": many(16) })).is_empty());
        assert_eq!(wrong(json!({ "labels": many(17) })), ["labels: too_many"]);
    }

    #[test]
    fn a_list_takes_labels_that_all_have_to_fit() {
        let of = |query: &[(&str, &str)]| {
            let query: Vec<_> = query.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            asked_for(&query).map(|(page, of)| (page.limit, of.state, of.labels)).map_err(|e| fields(&e).join(", "))
        };
        let wrong = |query: &[(&str, &str)]| of(query).err().unwrap_or_default();
        assert_eq!(of(&[]), Ok((50, None, vec![])));
        let both = [("label", "user:42"), ("state", "running"), ("label", "of:a:b"), ("limit", "7")];
        assert_eq!(of(&both), Ok((7, Some("running"), vec![json!({ "user": "42" }), json!({ "of": "a:b" })])));
        assert_eq!(wrong(&[("label", "user")]), "label: invalid_format");
        assert_eq!(wrong(&[("label", "User:1"), ("state", "gone")]), "state: invalid_value, label: invalid_format");
        assert_eq!(wrong(&[("label", "a:b"); 17]), "label: too_many");
        assert_eq!(wrong(&[("cursor", "?")]), "cursor: invalid_format");
    }

    #[test]
    fn whole_processors_are_whole_numbers() {
        let said = [250, 1000, 1500, 4000].map(|millis| cpus(millis).to_string());
        assert_eq!(said, ["0.25", "1", "1.5", "4"]);
    }
}
