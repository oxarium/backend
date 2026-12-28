//! Request and response bodies of the compute API, field for field as in
//! `contract/openapi.yaml` (iteration 4).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::user_migrations::MAX_FILES;
use crate::domain::{Actor, DeploymentStatus, ServiceKind, ServiceTier};
use crate::http::first;
use crate::models::AddonRef;

// ------------------------------------------------------------------ services

#[derive(Clone, Debug, Serialize)]
pub struct Service {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub kind: ServiceKind,
    pub root: String,
    /// `ServiceConfig` with defaults filled in.
    pub config: Value,
    pub config_keys_from_file: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// The services of a project, and beside them the apps of its repository that none of them runs
/// ([`crate::compute::choice`]).
#[derive(Clone, Debug, Serialize)]
pub struct ServiceList {
    pub data: Vec<Service>,
    pub found: Vec<FoundApp>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct CreateServiceRequest {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub root: Option<String>,
    pub config: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct UpdateServiceRequest {
    pub root: Option<String>,
    pub config: Option<Map<String, Value>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteServiceRequest {
    pub confirm_name: Option<String>,
    /// Every environment that runs it stops doing so first.
    pub everywhere: Option<bool>,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct ServiceResources {
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    /// Only of a service from a compose file: the caps that stand there (null: none). The two above
    /// are what it counts on its server then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_max_millis: Option<Option<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<Option<i64>>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct ResourcesInput {
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CronRun {
    #[serde(with = "time::serde::rfc3339")]
    pub scheduled_for: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub state: String,
    pub exit_code: Option<i32>,
    pub trigger: String,
}

/// Tenant view of an instance: no node, no address.
#[derive(Clone, Debug, Serialize)]
pub struct ServiceInstance {
    pub id: Uuid,
    pub deployment_id: Uuid,
    pub state: String,
    pub healthy: Option<bool>,
    pub restarts: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    pub memory_bytes: Option<i64>,
    pub cpu_millis: Option<i64>,
    pub last_exit: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceRuntime {
    pub service_id: Uuid,
    pub service_name: String,
    pub kind: ServiceKind,
    pub environment_id: Uuid,
    pub runtime: Option<String>,
    pub tier: ServiceTier,
    pub status: &'static str,
    pub status_message: Option<String>,
    /// Of a compose file: it has done its work, and has no container before the next deployment.
    pub ended: bool,
    pub deployment_id: Option<Uuid>,
    /// It is a part of this add-on, and not of the project's own code.
    pub addon: Option<AddonRef>,
    pub image: Option<String>,
    pub url: Option<String>,
    pub internal_host: Option<String>,
    pub replicas: i32,
    /// 1 for what can only run once: a cron service, a job, and one that writes to a disk.
    pub max_replicas: i32,
    pub resources: ServiceResources,
    /// The compute size (compute.md "Compute sizes"); null with platform
    /// billing off and for static services.
    pub size: Option<String>,
    pub size_pending: Option<String>,
    pub sleep_after_s: Option<i32>,
    pub public: bool,
    pub config_stale: bool,
    pub instances: Vec<ServiceInstance>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_request_at: Option<OffsetDateTime>,
    /// A Free service without requests: paused at this time unless one comes first
    /// (compute.md "Plan limits").
    #[serde(with = "time::serde::rfc3339::option")]
    pub pause_at: Option<OffsetDateTime>,
    /// Paused: visits do not wake it; `POST …/resume` does.
    #[serde(with = "time::serde::rfc3339::option")]
    pub paused_at: Option<OffsetDateTime>,
    /// Cron only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<Option<CronRun>>,
}

/// `PATCH /v1/environments/{id}/services/{service_id}`. `sleep_after_s` is
/// kept as JSON so an explicit `null` (never) differs from an absent key.
#[derive(Debug, Default, Deserialize)]
pub struct UpdateRuntimeRequest {
    pub replicas: Option<i64>,
    pub resources: Option<ResourcesInput>,
    /// A compute size name, with platform billing on.
    pub size: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub sleep_after_s: Option<Value>,
    pub public: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminUpdateRuntimeRequest {
    pub tier: Option<String>,
    pub resources: Option<ResourcesInput>,
    pub sandbox: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RestartRequest {
    pub service_ids: Option<Vec<String>>,
    pub empty_disks: Option<bool>,
}

/// Keeps `null` as `Some(Value::Null)`.
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

// ------------------------------------------------------------------ deployments

#[derive(Clone, Debug, Serialize)]
pub struct DeploymentSource {
    #[serde(rename = "type")]
    pub kind: String,
    pub deployment_id: Option<Uuid>,
    #[serde(rename = "kind")]
    pub source_kind: Option<String>,
    /// git and upload: the compose file of the repository that says what runs.
    pub compose_file: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeploymentBuild {
    pub service_id: Uuid,
    pub service_name: String,
    pub state: String,
    pub location: String,
    pub builder: Option<String>,
    /// What people call the thing it is made with: Next.js, Laravel.
    pub framework: Option<String>,
    pub runtime: Option<String>,
    pub start: Option<String>,
    pub image: Option<String>,
    pub image_bytes: Option<i64>,
    pub duration_ms: Option<i64>,
    pub reused: bool,
    pub strategy: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Deployment {
    pub id: Uuid,
    pub number: i32,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub status: DeploymentStatus,
    pub status_message: Option<String>,
    pub status_detail: Option<String>,
    pub source: DeploymentSource,
    pub trigger: String,
    pub git: Option<Value>,
    pub builds: Vec<DeploymentBuild>,
    /// The migration plan; `null` until the deployment is planned. In a list
    /// without its findings and warnings, only how many there are.
    pub migrations: Option<Box<RawValue>>,
    pub release_command: Option<Value>,
    /// Of an app's update that waits for its images. It can be canceled for as long as this is there.
    pub awaited_images: Option<AwaitedImages>,
    /// Of the first deployment of a preview: what it waits for in `planned`, and afterwards what it went on without.
    pub awaited_addons: Option<Vec<AddonRef>>,
    /// Of a build: what the project needs beside its code. `None` until it has begun.
    pub needs: Option<DeploymentNeeds>,
    /// Of a build that looked for one app and found several.
    pub choice: Option<DeploymentChoice>,
    pub approval_id: Option<Uuid>,
    pub schema_newer: bool,
    /// It starts this add-on.
    pub addon: Option<AddonRef>,
    pub created_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// Several apps where a build looked for the one of a service: a person says which of them run
/// ([`crate::compute::choice`]).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeploymentChoice {
    pub service_name: String,
    pub apps: Vec<FoundApp>,
    /// A compose file that can run in place of them.
    #[serde(default)]
    pub compose: Option<FoundCompose>,
}

/// A compose file of a repository, and what is in it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct FoundCompose {
    /// Its path from the top of the repository.
    pub file: String,
    pub services: Vec<FoundService>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct FoundService {
    pub name: String,
    pub built: bool,
    /// As the file has it.
    pub image: Option<String>,
    /// Not behind a profile that is off, and not only there for developing.
    pub started: bool,
}

/// One of them, as a service of its own would be set up.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct FoundApp {
    pub name: String,
    pub kind: ServiceKind,
    pub root: String,
    /// What it is made with, as people call it, or its builder.
    pub framework: Option<String>,
    /// How this one is built, where one folder holds several.
    pub build: Option<String>,
}

/// What a project needs beside its code, and what has come of it ([`crate::compute::needs`]).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DeploymentNeeds {
    /// Variables that the deployment made: keys, and the names that the project has for its database and its add-ons.
    pub made: Vec<String>,
    /// It works with PostgreSQL: `made` with the deployment, or `there` before it.
    pub database: Option<String>,
    /// Services that keep their data in a file beside their code: those that got a disk with the deployment, and those
    /// where a person has to look at it.
    pub disks: Vec<NeededDisk>,
    pub addons: Vec<NeededAddon>,
    /// What its example of a `.env` lists and the environment does not have.
    pub variables: Vec<NeededVariable>,
    /// Names under which its code reads its own address, and which nobody has set: the platform says it.
    #[serde(default)]
    pub address: Vec<String>,
    /// Of a build that failed: what its code reads and the environment has, but builds do not see.
    #[serde(default)]
    pub build: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NeededDisk {
    pub service_name: String,
    /// The folder for a disk that would hold the file. None: only the code knows where it lies.
    pub path: Option<String>,
    /// What has to be set for that, name and value.
    pub variables: std::collections::BTreeMap<String, String>,
    /// The deployment has made it.
    #[serde(default)]
    pub made: bool,
    /// The file comes with the repository, and nothing in the code writes to it, as far as the builder can see.
    #[serde(default)]
    pub only_read: bool,
}

/// A disk of a project's own service.
#[derive(Clone, Debug, Serialize)]
pub struct Disk {
    pub id: Uuid,
    /// `<service>/<name>`.
    pub name: String,
    pub service_name: String,
    /// Its folder in the container that serves.
    pub path: Option<String>,
    pub bytes_used: Option<i64>,
    pub in_use: bool,
    pub backed_up: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub lost_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NeededAddon {
    pub slug: String,
    pub variables: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct NeededVariable {
    pub key: String,
    pub example: String,
}

/// How many of the different images that an update has to start are on its server.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct AwaitedImages {
    pub held: u32,
    pub needed: u32,
}

/// `DeploymentCreated`: `upload` is only set for upload sources (a later slice).
#[derive(Clone, Debug, Serialize)]
pub struct DeploymentCreated {
    #[serde(flatten)]
    pub deployment: Deployment,
    pub upload: Option<Value>,
}

#[derive(Default, Deserialize)]
pub struct MigrationFileInput {
    pub name: Option<String>,
    pub sql: Option<String>,
}

/// The files of a request, as many as it may have and one more ([`first`]).
pub fn migration_files<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<MigrationFileInput>>, D::Error> {
    first::list(from, MAX_FILES)
}

/// Images that one deployment brings.
pub const MAX_IMAGES: usize = 10;

fn images<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, MAX_IMAGES)
}

/// Words of a command in a container, and names that it gets more.
pub const MAX_WORDS: usize = 64;
pub const MAX_NAMES: usize = 16;

fn words<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<String>>, D::Error> {
    first::list(from, MAX_WORDS)
}

fn names<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, MAX_NAMES)
}

/// `POST …/services/{service_id}/commands` (exec.md). Not `Debug`: what `env` and `stdin` say is secret.
#[derive(Default, Deserialize)]
pub struct CreateCommandRequest {
    #[serde(default, deserialize_with = "words")]
    pub command: Option<Vec<String>>,
    #[serde(default, deserialize_with = "names")]
    pub env: Option<BTreeMap<String, String>>,
    pub stdin: Option<String>,
    pub timeout_s: Option<i64>,
    pub instance_id: Option<String>,
    pub wait_s: Option<i64>,
}

/// The size of a terminal, in characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub cols: u32,
    pub rows: u32,
}

impl Window {
    pub const MAX: u32 = 10_000;

    pub fn fits(self) -> bool {
        [self.cols, self.rows].iter().all(|n| (1..=Self::MAX).contains(n))
    }
}

/// The first message of a terminal's client (exec.md): what it wants to start. Not `Debug`: what `env` says is secret.
#[derive(Default, Deserialize)]
pub struct StartTerminal {
    /// `None`: a shell.
    #[serde(default, deserialize_with = "words")]
    pub command: Option<Vec<String>>,
    #[serde(default, deserialize_with = "names")]
    pub env: Option<BTreeMap<String, String>>,
    /// `None`: no terminal, and its two outputs stay apart.
    pub terminal: Option<Window>,
    /// Which one of a service. A sandbox is itself one.
    pub instance_id: Option<String>,
    /// Where it begins. Only in a sandbox.
    pub folder: Option<String>,
}

/// `ServiceCommand`: a command in a container and what came of it. Not `Debug`: a program may print what is secret.
#[derive(Clone, Serialize)]
pub struct ServiceCommand {
    pub id: Uuid,
    pub service_id: Uuid,
    pub instance_id: Option<Uuid>,
    pub command: Vec<String>,
    /// `waiting`, `running`, `ended` or `failed`.
    pub state: String,
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub stdout: String,
    pub stderr: String,
    /// There was more in front of what is here.
    pub truncated: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended_at: Option<OffsetDateTime>,
}

/// Values that one request gives for an app.
pub const MAX_VALUES: usize = 200;
/// Services of an app that one request decides about.
pub const MAX_MANAGED: usize = 30;
/// Variables of an add-on that one request names.
pub const MAX_KEYS: usize = 30;

pub fn values<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, MAX_VALUES)
}

pub fn managed<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, bool>>, D::Error> {
    first::by_name(from, MAX_MANAGED)
}

pub fn keys<'de, D: Deserializer<'de>>(from: D) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    first::by_name(from, MAX_KEYS)
}

/// Deliberately no `Debug`: people paste passwords into compose files.
#[derive(Default, Deserialize)]
pub struct SourceInput {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "images")]
    pub images: Option<BTreeMap<String, String>>,
    /// git: the commit, or the branch whose head is deployed.
    pub sha: Option<String>,
    pub branch: Option<String>,
    /// upload: the archive's digest and size.
    pub sha256: Option<String>,
    pub size_bytes: Option<i64>,
    /// git and upload: the compose file of the repository that says what runs. What stands below for `compose` belongs to
    /// it as well.
    pub compose_file: Option<String>,
    pub config: Option<String>,
    #[serde(default, deserialize_with = "migration_files")]
    pub migrations: Option<Vec<MigrationFileInput>>,
    pub seed: Option<String>,
    /// compose: the file, its `oxarium.json`, and what somebody says about the app
    /// ([`crate::service::apps`]).
    pub compose: Option<String>,
    pub settings: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "values")]
    pub values: Option<BTreeMap<String, String>>,
    #[serde(default, deserialize_with = "managed")]
    pub managed: Option<BTreeMap<String, bool>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct GitInput {
    pub repository: Option<String>,
    pub sha: Option<String>,
    pub branch: Option<String>,
    pub message: Option<String>,
    pub author: Option<String>,
    pub pull_request: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PreviewInput {
    pub branch: Option<String>,
}

/// Deliberately no `Debug`: migration SQL stays out of logs.
#[derive(Default, Deserialize)]
pub struct CreateDeploymentRequest {
    pub empty_disks: Option<bool>,
    /// Of a project with a compose file of its repository.
    pub without_backup: Option<bool>,
    /// Names of the apps that a build has found: each becomes a service first.
    pub apps: Option<Vec<String>>,
    pub source: Option<SourceInput>,
    pub git: Option<GitInput>,
    pub preview: Option<PreviewInput>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PromoteRequest {
    pub environment_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RollbackRequest {
    pub deployment_id: Option<String>,
}

// ------------------------------------------------------------------ project summary

#[derive(Clone, Debug, Serialize)]
pub struct SummaryDatabase {
    pub id: Uuid,
    pub environment_id: Option<Uuid>,
    pub status: String,
    pub status_message: Option<String>,
    pub tier: String,
    pub size_bytes: Option<i64>,
    pub quota_bytes: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SummaryDeployment {
    pub id: Uuid,
    pub number: i32,
    pub status: String,
    pub status_message: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub git_sha: Option<String>,
    pub git_message: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SummaryCompute {
    pub services: i64,
    pub running: i64,
    pub sleeping: i64,
    pub failed: i64,
    pub active_deployment: Option<SummaryDeployment>,
    pub latest_deployment: Option<SummaryDeployment>,
    pub url: Option<String>,
    pub disks: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SummaryApprovals {
    pub pending: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SummaryActivity {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub action: String,
    pub actor: Actor,
}

/// `ProjectSummary.auth`, from the control plane's counters.
#[derive(Clone, Debug, Serialize)]
pub struct SummaryAuth {
    pub enabled: bool,
    pub login_url: Option<String>,
    pub users: i64,
    pub new_users_7d: i64,
    pub sign_ins_24h: i64,
}

/// `ProjectSummary.billing`, from the control plane's copies.
#[derive(Clone, Debug, Serialize)]
pub struct SummaryBilling {
    pub currency: String,
    pub revenue_30d: i64,
    pub payments_30d: i64,
    pub pending_payments: i64,
    pub active_subscriptions: i64,
    pub needs_attention: i64,
}

/// `ProjectSummary.analytics`: the environment's last 7 days (in the
/// project's time zone) and the 7 before.
#[derive(Clone, Debug, Serialize)]
pub struct SummaryAnalytics {
    pub visitors_7d: i64,
    pub pageviews_7d: i64,
    pub visitors_previous_7d: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProjectSummary {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// The database of `environment_id`.
    pub database: Option<SummaryDatabase>,
    /// The database of every environment of the project that has one.
    pub databases: Vec<SummaryDatabase>,
    pub compute: Option<SummaryCompute>,
    pub auth: Option<SummaryAuth>,
    pub billing: Option<SummaryBilling>,
    pub analytics: Option<SummaryAnalytics>,
    pub approvals: SummaryApprovals,
    pub last_activity: Option<SummaryActivity>,
}
