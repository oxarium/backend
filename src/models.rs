//! Response bodies, field-for-field as in `contract/openapi.yaml`.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, ApprovalAction, ApprovalStatus, EnvironmentKind, Role, ScopeSet};

#[derive(Clone, Debug, Serialize)]
pub struct Meta {
    pub version: &'static str,
    /// `OXARIUM_EDITION`: `self_host` or `cloud`.
    pub edition: &'static str,
    /// How console accounts sign in here (`password`, `github`, `google`, `email_link`).
    pub sign_in_methods: Vec<&'static str>,
    /// `CONSOLE_SIGNUPS`: `open` or `invite_only`.
    pub signups: &'static str,
    pub setup_required: bool,
    /// Host of the instance's image registry; `None` while there is none.
    pub registry_host: Option<String>,
    /// Where the console is (`PUBLIC_DASHBOARD_URL`), for a program that sends a person to one of its pages.
    pub console_url: String,
    pub features: Vec<&'static str>,
    /// Why `git` is not among them: nothing is built from a repository here.
    pub cannot_build: Option<&'static str>,
    /// The same of `sandboxes`.
    pub cannot_sandbox: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Account {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub mfa_enabled: bool,
    /// WS-04: TOTP must be turned on before this account may change anything.
    pub mfa_required: bool,
    /// Instance operator (manages servers).
    pub operator: bool,
    /// How it confirms a recent sign-in: `totp`, `password` or `sign_in` (neither).
    pub confirm_with: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct Workspace {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: Role,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// `active`, `pending_payment`, `grace`, `suspended` (platform-billing.md "Prepaid plans")
    /// or `pending_deletion` (leaving.md).
    pub status: String,
    /// `IDR` or `USD`, the currency it pays in; null with platform billing off.
    pub currency: Option<String>,
    /// When a workspace `pending_deletion` is purged (leaving.md); null otherwise.
    #[serde(with = "time::serde::rfc3339::option")]
    pub purge_at: Option<OffsetDateTime>,
    /// Only when a workspace was just created on a paid plan: its first period's payment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkout: Option<crate::platform::prepaid::PlatformCheckout>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkspaceSummary {
    pub projects: i64,
    pub members: i64,
    pub pending_approvals: i64,
    pub active_tokens: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MeResponse {
    pub account: Account,
    pub workspaces: Vec<Workspace>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SetupResponse {
    pub account: Account,
    pub workspace: Workspace,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    Ok,
    MfaRequired,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoginResponse {
    pub status: LoginStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<Account>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_ticket: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TotpEnrollment {
    pub secret: String,
    pub otpauth_uri: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Session {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub current: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Member {
    pub account_id: Uuid,
    pub email: String,
    pub name: String,
    pub role: Role,
    #[serde(with = "time::serde::rfc3339")]
    pub joined_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub role: Role,
    pub invited_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct InvitationCreated {
    #[serde(flatten)]
    pub invitation: Invitation,
    pub accept_url: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct InvitationPreview {
    pub workspace_name: String,
    pub email: String,
    pub role: Role,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub account_exists: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Project {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    pub slug: String,
    /// Immutable; part of default hostnames and image repositories.
    #[serde(rename = "ref")]
    pub project_ref: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The app that it was made for, null for every other project. Absent on a server without apps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<Option<InstalledApp>>,
}

/// The app of a project, as every list of projects shows it.
#[derive(Clone, Debug, Serialize)]
pub struct InstalledApp {
    /// None: a compose file of somebody's own.
    pub slug: Option<String>,
    pub name: String,
    pub logo_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Environment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub kind: EnvironmentKind,
    pub variables_count: i64,
    /// The branch a preview environment follows (set by the GitHub slice).
    pub git_branch: Option<String>,
    pub auto_created: bool,
    /// The newest `ready` deployment.
    pub active_deployment_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// An add-on of a project (addons.md), where something says that it is a part of one.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AddonRef {
    pub id: Uuid,
    pub name: String,
}

/// Variables never carry their value.
#[derive(Clone, Debug, Serialize)]
pub struct Variable {
    pub key: String,
    pub managed: bool,
    /// It gives the variable and has its name.
    pub addon: Option<AddonRef>,
    /// Builds see it too, not only what runs.
    pub build: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub updated_by: Actor,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiToken {
    pub id: Uuid,
    pub name: String,
    pub prefix: String,
    pub scopes: ScopeSet,
    pub project_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    pub created_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiTokenCreated {
    #[serde(flatten)]
    pub token: ApiToken,
    /// The secret, returned exactly once.
    #[serde(rename = "token")]
    pub secret: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApprovalResource {
    /// `None` only for a workspace-level `ledger.adjust` or `billing.connection`.
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
    pub environment_id: Option<Uuid>,
    pub environment_name: Option<String>,
    pub environment_kind: Option<EnvironmentKind>,
    /// `variable.*` only.
    pub key: Option<String>,
    pub replaces_existing: bool,
    pub database_id: Option<Uuid>,
    pub database_ref: Option<String>,
    /// `deployment.release` only.
    pub deployment_id: Option<Uuid>,
    /// `service.*` only.
    pub service_id: Option<Uuid>,
    /// The add-on that it is about, whatever the action is. None of an `addon.add`: there is none yet.
    pub addon_id: Option<Uuid>,
    /// `data_api.update` only: the whole setting as it was asked for.
    pub data_api: Option<serde_json::Value>,
    /// One line that says what will happen. A long one is only the beginning, and says so.
    pub detail: Option<String>,
    /// `service.exec` only: the whole command, the names in `env`, how long its input is and how much time it has.
    /// Only in the answer for one approval.
    pub exec: Option<serde_json::Value>,
    /// `database.query` only: the whole statement. Only in the answer for one approval.
    pub sql: Option<String>,
}

/// Approvals never carry the pending value.
#[derive(Clone, Debug, Serialize)]
pub struct Approval {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub status: ApprovalStatus,
    pub action: ApprovalAction,
    pub resource: ApprovalResource,
    pub requested_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub decided_by: Option<Actor>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub decided_at: Option<OffsetDateTime>,
    pub note: Option<String>,
    /// The requester's `X-Change-Reason`, if any.
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditResource {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: Option<String>,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub actor: Actor,
    pub action: String,
    pub resource: Option<AuditResource>,
    pub project_id: Option<Uuid>,
    pub ip: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct DataList<T> {
    pub data: Vec<T>,
}

/// An instance operator (`/v1/admin/operators`).
#[derive(Clone, Debug, Serialize)]
pub struct Operator {
    pub account_id: Uuid,
    pub email: String,
    pub name: String,
    pub mfa_enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub granted_at: OffsetDateTime,
}

/// `GET /v1/auth/token`: the calling API token and its workspace.
#[derive(Clone, Debug, Serialize)]
pub struct TokenInfo {
    pub token: ApiToken,
    pub workspace: Workspace,
}
