//! Apps in the words of the API (contract openapi.yaml, tag `apps`). No type here has `Debug`: a default
//! of somebody's own file can be a password.

use oxa_compose::{Plan, Reason, Service};
use serde::Serialize;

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
    job: bool,
    waits_for: Vec<String>,
}

#[derive(Serialize)]
struct CheckedVolume {
    name: String,
    services: Vec<String>,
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
    pub default: String,
}

/// A Postgres of the file, and where it is.
#[derive(Serialize)]
pub struct AppDatabase {
    pub service: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub shared: bool,
    pub reason: Option<&'static str>,
}

pub fn databases(plan: &Plan) -> Vec<AppDatabase> {
    let of = |database: &oxa_compose::Database| AppDatabase {
        service: database.service.clone(),
        kind: "postgres",
        shared: database.reason.is_none(),
        reason: database.reason.map(Reason::as_str),
    };
    plan.databases.iter().map(of).collect()
}

pub fn variables(plan: &Plan) -> Vec<AppVariable> {
    let of = |(name, default): &(String, String)| AppVariable { name: name.clone(), default: default.clone() };
    plan.variables.iter().map(of).collect()
}

/// `errors`: everything that stands in the way, those of the plan among them.
pub fn check(plan: &Plan, images: &Images, space: &Space, errors: Vec<AppFinding>) -> AppCheck {
    let service = |service: &Service| CheckedService {
        name: service.name.clone(),
        compose_name: service.compose_name.clone(),
        kind: kind_of(service.role),
        image: service.image.to_string(),
        job: service.job,
        waits_for: service.waits_for.iter().map(|wait| wait.service.clone()).collect(),
    };
    let port = |web: &oxa_compose::Web| AppPort { service: web.service.clone(), port: web.port };
    let question = |question: &oxa_compose::Question| AppQuestion {
        name: question.name.clone(),
        label: question.label.clone(),
        kind: question.kind.as_str(),
        choices: question.choices.clone(),
        default: question.default.clone(),
        optional: question.optional,
        generated: question.generated,
    };
    let mib = |bytes: i64| bytes / MIB;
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
        questions: plan.questions.iter().map(question).collect(),
        variables: variables(plan),
        notes: plan.notes.iter().cloned().map(AppFinding::from).chain(space.note.clone()).collect(),
        errors,
        memory_mb: plan.memory_bytes.map(|bytes| mib(i64::try_from(bytes).unwrap_or(i64::MAX))),
        memory_free_mb: space.free_bytes.map(mib),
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
