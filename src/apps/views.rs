//! Apps in the words of the API (contract openapi.yaml, tag `apps`). No type here has `Debug`: a default
//! of somebody's own file can be a password.

use oxa_compose::{Login, Plan, Question, Reason, Service};
use serde::Serialize;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use uuid::Uuid;

use super::catalogue::Translations;
use super::images::{Images, download_bytes};
use super::source::{config_of, kind_of};
use crate::domain::ServiceKind;
use crate::error::{AppError, AppFinding, AppResult};

const MIB: i64 = 1 << 20;

/// What the servers have left for an app, and what that means for it.
#[derive(Default)]
pub struct Space {
    /// None: there is no server.
    pub free_bytes: Option<i64>,
    pub note: Option<AppFinding>,
    pub error: Option<AppFinding>,
}

/// What an install would make.
#[derive(Serialize)]
pub struct AppCheck {
    services: Vec<CheckedService>,
    volumes: Vec<CheckedVolume>,
    databases: Vec<AppDatabase>,
    web: Vec<AppPort>,
    web_choices: Vec<AppPort>,
    questions: Vec<AppQuestion>,
    variables: Vec<AppVariable>,
    release: Vec<AppRelease>,
    notes: Vec<AppFinding>,
    errors: Vec<AppFinding>,
    memory_mb: Option<i64>,
    memory_free_mb: Option<i64>,
    download_bytes: Option<i64>,
}

#[derive(Serialize)]
struct CheckedService {
    name: String,
    compose_name: String,
    kind: ServiceKind,
    image: String,
    /// Out of its repository.
    built: bool,
    job: bool,
    waits_for: Vec<String>,
}

#[derive(Serialize)]
struct CheckedVolume {
    name: String,
    services: Vec<String>,
}

/// What runs once before a service starts in a new version.
#[derive(Serialize)]
struct AppRelease {
    /// Its name in the compose file.
    service: String,
    command: String,
}

#[derive(Serialize)]
pub struct AppPort {
    /// Its name in the compose file.
    pub service: String,
    pub port: u16,
}

#[derive(Serialize)]
pub struct AppQuestion {
    name: String,
    label: String,
    #[serde(rename = "type")]
    kind: &'static str,
    choices: Vec<String>,
    default: Option<String>,
    optional: bool,
    generated: bool,
}

#[derive(Serialize)]
pub struct AppVariable {
    pub name: String,
    /// None: whoever asks may not read the file that it stands in.
    pub default: Option<String>,
}

/// A Postgres of the file, and where it is.
#[derive(Serialize)]
pub struct AppDatabase {
    pub service: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub shared: bool,
    pub reason: Option<&'static str>,
    /// Of a shared one that is there.
    pub bytes_used: Option<i64>,
}

pub fn question(question: &Question, default: Option<String>) -> AppQuestion {
    AppQuestion {
        name: question.name.clone(),
        label: question.label.clone(),
        kind: question.kind.as_str(),
        choices: question.choices.clone(),
        default,
        optional: question.optional,
        generated: question.generated,
    }
}

/// What the whole app takes in normal use, in MiB.
pub fn memory_mb(plan: &Plan) -> Option<i64> {
    plan.memory_bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX) / MIB)
}

pub fn databases(plan: &Plan) -> Vec<AppDatabase> {
    let of = |database: &oxa_compose::Database| AppDatabase {
        service: database.service.clone(),
        kind: "postgres",
        shared: database.reason.is_none(),
        reason: database.reason.map(Reason::as_str),
        bytes_used: None,
    };
    plan.databases.iter().map(of).collect()
}

/// `with_defaults`: people paste passwords there, in files of their own.
pub fn variables(plan: &Plan, with_defaults: bool) -> Vec<AppVariable> {
    let of = |(name, default): &(String, String)| AppVariable {
        name: name.clone(),
        default: with_defaults.then(|| default.clone()),
    };
    plan.variables.iter().map(of).collect()
}

/// The app that a project is.
#[derive(Serialize)]
pub struct ProjectApp {
    /// The compose file of the project's repository that it runs.
    pub file: Option<String>,
    pub slug: Option<String>,
    pub name: String,
    pub revision: Option<String>,
    pub update: Option<NewerRevision>,
    #[serde(with = "time::serde::rfc3339")]
    pub installed_at: OffsetDateTime,
    pub web: Vec<AppAddress>,
    pub volumes: Vec<AppVolume>,
    pub databases: Vec<AppDatabase>,
    pub variables: Vec<AppVariable>,
    pub notes: Vec<AppFinding>,
    pub login: Option<AppLogin>,
    pub translations: Translations,
}

#[derive(Serialize)]
pub struct NewerRevision {
    pub revision: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Serialize)]
pub struct AppAddress {
    pub service_id: Uuid,
    pub service_name: String,
    pub url: Option<String>,
}

#[derive(Serialize)]
pub struct AppVolume {
    pub id: Uuid,
    pub name: String,
    pub service_names: Vec<String>,
    pub bytes_used: Option<i64>,
    pub in_use: bool,
}

/// How somebody gets in the first time.
#[derive(Serialize)]
pub struct AppLogin {
    user: Option<String>,
    password: Option<String>,
    note: Option<String>,
}

impl From<Login> for AppLogin {
    fn from(login: Login) -> Self {
        let Login { user, password, note } = login;
        Self { user, password, note }
    }
}

/// A compose file as it was installed, to be changed and sent back.
#[derive(Serialize)]
pub struct AppSourceText {
    pub compose: String,
    pub settings: Option<Box<RawValue>>,
}

/// `errors`: everything that stands in the way, those of the plan among them.
pub fn check(plan: &Plan, images: &Images, space: &Space, errors: Vec<AppFinding>) -> AppCheck {
    let service = |service: &Service| CheckedService {
        name: service.name.clone(),
        compose_name: service.compose_name.clone(),
        kind: kind_of(service.role),
        image: service.image.to_string(),
        built: service.built.is_some(),
        job: service.job,
        waits_for: service.waits_for.iter().map(|wait| wait.service.clone()).collect(),
    };
    let port = |web: &oxa_compose::Web| AppPort { service: web.service.clone(), port: web.port };
    let release = plan.release.iter();
    let release = release.map(|one| AppRelease { service: one.service.clone(), command: one.command.clone() });
    AppCheck {
        services: plan.services.iter().map(service).collect(),
        volumes: plan
            .volumes
            .iter()
            .map(|volume| CheckedVolume { name: volume.name.clone(), services: volume.services.clone() })
            .collect(),
        databases: databases(plan),
        web: plan.web.iter().map(port).collect(),
        web_choices: plan.web_choices.iter().map(port).collect(),
        questions: plan.questions.iter().map(|q| question(q, q.default.clone())).collect(),
        variables: variables(plan, true),
        release: release.collect(),
        notes: plan.notes.iter().cloned().map(AppFinding::from).chain(space.note.clone()).collect(),
        errors,
        memory_mb: memory_mb(plan),
        memory_free_mb: space.free_bytes.map(|bytes| bytes / MIB),
        download_bytes: download_bytes(plan, images),
    }
}

/// Everything of a plan that somebody can see, before its deployment begins and after.
pub fn seen(plan: &Plan) -> AppResult<serde_json::Value> {
    let errors = plan.errors.iter().cloned().map(AppFinding::from).collect();
    let check = check(plan, &Images::new(), &Space::default(), errors);
    let configs: Vec<_> = plan.services.iter().map(|service| config_of(service).to_stored()).collect();
    serde_json::to_value((check, configs)).map_err(AppError::internal)
}
