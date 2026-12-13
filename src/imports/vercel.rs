//! The Vercel REST API (migration.md "MG-03"), through the outbound client:
//! https only, public addresses only, 10 s per call, 4 MiB per answer, no
//! redirects. The token goes in one header and nowhere else; an error says
//! what failed, never what Vercel answered.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use super::JobError;
use crate::outbound::{self, Request};
use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(10);
const ANSWER_MAX: usize = 4 << 20;
/// Domain pages read (100 each).
const DOMAIN_PAGES: usize = 3;
pub const VARIABLES_MAX: usize = 500;

/// What a request names. Deliberately no `Debug` (the token).
pub struct Target {
    pub token: String,
    pub project: String,
    pub team_id: Option<String>,
}

fn alphabet(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn valid_token(token: &str) -> bool {
    (8..=256).contains(&token.len()) && alphabet(token)
}

pub fn valid_name(name: &str) -> bool {
    (1..=100).contains(&name.len()) && alphabet(name)
}

#[derive(Debug, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub framework: Option<String>,
    #[serde(rename = "buildCommand")]
    pub build_command: Option<String>,
    #[serde(rename = "outputDirectory")]
    pub output_directory: Option<String>,
    #[serde(rename = "rootDirectory")]
    pub root_directory: Option<String>,
    #[serde(rename = "installCommand")]
    pub install_command: Option<String>,
}

impl Project {
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "framework": self.framework,
            "build_command": self.build_command,
            "output_directory": self.output_directory,
            "root_directory": self.root_directory,
            "install_command": self.install_command,
        })
    }
}

/// Deliberately no `Debug` (the value).
#[derive(Deserialize)]
pub struct Env {
    pub key: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub target: Targets,
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(rename = "gitBranch", default)]
    pub git_branch: Option<String>,
}

/// Vercel answers `target` as a list or, for older variables, one string.
#[derive(Default, Deserialize)]
#[serde(untagged)]
pub enum Targets {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

impl Targets {
    pub fn list(&self) -> Vec<String> {
        match self {
            Targets::None => Vec::new(),
            Targets::One(t) => vec![t.clone()],
            Targets::Many(list) => list.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Domain {
    pub name: String,
    #[serde(default)]
    pub redirect: Option<String>,
    #[serde(rename = "gitBranch", default)]
    pub git_branch: Option<String>,
}

pub struct Fetched {
    pub project: Project,
    pub envs: Vec<Env>,
    pub domains: Vec<Domain>,
}

fn base(state: &AppState) -> &str {
    state.config.vercel_api_url.trim_end_matches('/')
}

fn with_team(path: String, target: &Target) -> String {
    match &target.team_id {
        Some(team) if path.contains('?') => format!("{path}&teamId={team}"),
        Some(team) => format!("{path}?teamId={team}"),
        None => path,
    }
}

async fn get(state: &AppState, target: &Target, path: String) -> Result<Value, JobError> {
    let url = format!("{}{}", base(state), with_team(path, target));
    let mut request = Request::get(&url).header("authorization", format!("Bearer {}", target.token));
    request.timeout = TIMEOUT;
    request.max_bytes = ANSWER_MAX;
    let answer = outbound::fetch(state, request).await.map_err(|e| {
        tracing::info!(error = %e, "vercel request failed");
        JobError::new("vercel_unavailable", "Vercel did not answer.")
    })?;
    match answer.status.as_u16() {
        200 => answer
            .json()
            .ok_or_else(|| JobError::new("vercel_unavailable", "Vercel answered with something else than JSON.")),
        401 | 403 => Err(JobError::new("vercel_unauthorized", "Vercel refused the token.")),
        404 => Err(JobError::new("vercel_not_found", "Vercel has no such project (or team).")),
        status => Err(JobError::new("vercel_unavailable", &format!("Vercel answered {status}."))),
    }
}

fn decode<T: serde::de::DeserializeOwned>(value: Value, what: &str) -> Result<T, JobError> {
    serde_json::from_value(value)
        .map_err(|_| JobError::new("vercel_unavailable", &format!("Vercel's {what} had an unexpected shape.")))
}

/// Project, variables (decrypted) and domains.
pub async fn fetch(state: &AppState, target: &Target) -> Result<Fetched, JobError> {
    let project: Project = decode(get(state, target, format!("/v9/projects/{}", target.project)).await?, "project")?;
    if !valid_name(&project.id) {
        return Err(JobError::new("vercel_unavailable", "Vercel answered an unexpected project id."));
    }
    #[derive(Deserialize)]
    struct Envs {
        #[serde(default)]
        envs: Vec<Env>,
    }
    let envs: Envs =
        decode(get(state, target, format!("/v10/projects/{}/env?decrypt=true", project.id)).await?, "variables")?;
    #[derive(Deserialize)]
    struct Page {
        #[serde(default)]
        domains: Vec<Domain>,
        #[serde(default)]
        pagination: Option<Pagination>,
    }
    #[derive(Deserialize)]
    struct Pagination {
        next: Option<i64>,
    }
    let mut domains = Vec::new();
    let mut until: Option<i64> = None;
    for _ in 0..DOMAIN_PAGES {
        let mut path = format!("/v9/projects/{}/domains?limit=100", project.id);
        if let Some(until) = until {
            path.push_str(&format!("&until={until}"));
        }
        let page: Page = decode(get(state, target, path).await?, "domains")?;
        domains.extend(page.domains);
        match page.pagination.and_then(|p| p.next) {
            Some(next) => until = Some(next),
            None => break,
        }
    }
    Ok(Fetched { project, envs: envs.envs, domains })
}

/// Our builder for a Vercel framework preset.
pub fn builder(framework: Option<&str>) -> &'static str {
    match framework {
        Some("nextjs") => "nextjs",
        Some("vite") => "vite",
        _ => "auto",
    }
}
