//! The single error type of the API and its RFC 9457 problem+json rendering.
//!
//! Handlers and services return `AppError`; `IntoResponse` attaches a
//! [`Problem`] to the response extensions and the `finalize` middleware
//! serialises it together with the request id. Anything that produces an
//! error response without a `Problem` (router 405, body limits, timeouts,
//! panics) is normalised by the same middleware, so every error the API emits
//! has the contract's shape.

use std::fmt;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    ValidationFailed,
    Unauthenticated,
    InvalidCredentials,
    MfaInvalid,
    RecentSignInRequired,
    SessionExpired,
    CsrfRejected,
    Forbidden,
    NotFound,
    Conflict,
    AlreadySetUp,
    SetupTokenInvalid,
    NameTaken,
    EmailTaken,
    SignInRequired,
    LastOwner,
    ConfirmationMismatch,
    ProductionProtected,
    ApprovalNotPending,
    MfaSetupRequired,
    LastOperator,
    NodeNotDrained,
    // Admin console (admin.md).
    AccountDisabled,
    AccountIsOperator,
    ProjectSuspended,
    // Databases (database.md).
    VariableManaged,
    DatabaseExists,
    DatabaseBusy,
    DatabaseNotReady,
    /// A server of the project's databases runs an agent that does not know the Data API yet.
    DataApiNotReady,
    /// The Data API's setting is not what it was when the change was asked for (docs/data-api.md section 3), or when the
    /// preview of an import was read (migration.md).
    DataApiChanged,
    /// A login's previous password still works: one rotation at a time (database.md).
    RotationInProgress,
    QueryFailed,
    /// An analytics query over its time or size limit (insights.md "Answers").
    QueryTooLarge,
    ExtensionNotAllowed,
    ExtensionInUse,
    RestoreTargetOutOfRange,
    RestoreArchMismatch,
    ApprovalInvalid,
    /// A workspace waiting for (or overdue on) its prepaid plan (platform-billing.md).
    PaymentRequired,
    /// A workspace's prepaid credit is used up: new builds wait (platform-billing.md "Usage above the plan").
    CreditExhausted,
    /// A workspace scheduled for deletion (leaving.md): nothing new starts.
    WorkspacePendingDeletion,
    // Compute (compute.md).
    ComputeNotReady,
    BuildsUnavailable,
    DeploymentInProgress,
    DeploymentNotPromotable,
    NoRollbackTarget,
    ServiceNotRunning,
    TooManyCommands,
    /// No server has room for one more sandbox now (sandboxes.md "The server").
    NoRoom,
    SandboxEnded,
    SandboxStarting,
    /// There is no name that a port of a sandbox could have.
    NoAddress,
    AgentOutdated,
    OtherConsole,
    PreviewLimit,
    DomainTaken,
    SourceTooLarge,
    RepositoryNotLinked,
    GithubNotConfigured,
    GithubStateInvalid,
    NotSupported,
    TierLimitExceeded,
    /// The workspace's plan does not allow this (compute.md "Compute sizes").
    PlanRequired,
    /// The workspace is at a limit of its plan (prd.md "Cloud plans").
    PlanLimit,
    /// The free tier is at capacity: new Free resources wait (prd.md "Cloud plans").
    Capacity,
    /// The account already runs its active Free projects (prd.md "Cloud plans").
    FreeActiveLimit,
    /// The workspace sent its auth emails of the hour through the instance's sender.
    MailQuotaExceeded,
    MigrationChanged,
    MigrationLockTimeout,
    // Apps from compose files (apps.md).
    /// Docker Compose would not read the file either.
    ComposeInvalid,
    /// Something in the file stands in the way of an install.
    ComposeNotSupported,
    /// The app's newest file still names this disk.
    VolumeInUse,
    /// A backup of this app is being made (app-backups.md).
    BackupRunning,
    /// The disks of this app went with a lost server.
    DisksLost,
    /// The environment has as many add-ons as it can have (addons.md).
    AddonLimitReached,
    // Imports (migration.md).
    ImportInProgress,
    ImportNotReady,
    // Unified Auth (auth.md "Failure mapping").
    AuthNotReady,
    AuthDisabled,
    NotInPreview,
    IssuerInUse,
    WebhookLimitReached,
    SessionAttributesTooLarge,
    // Ledger and Billing (billing.md "Failure mapping").
    BillingNotReady,
    LedgerNotEnabled,
    NoPaymentConnection,
    UserRequired,
    InsufficientBalance,
    IdempotencyKeyReused,
    ConnectionCheckFailed,
    /// Instance settings: the group is set in the environment (self-host.md).
    SetInEnvironment,
    DatabaseUnavailable,
    // Agent listener (fleet-protocol.md).
    JoinTokenInvalid,
    ClientCertificateRequired,
    CertificateExpired,
    NodeRevoked,
    RateLimited,
    PayloadTooLarge,
    /// 507: the server's disk is almost full (the registry on a self-hosted
    /// server takes no push until there is room again).
    DiskFull,
    /// 408: a request's body was not whole within its deadline.
    RequestTimeout,
    /// 503: too many requests in flight, or the database pool is exhausted.
    Overloaded,
    Internal,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::ValidationFailed => "validation_failed",
            Self::Unauthenticated => "unauthenticated",
            Self::InvalidCredentials => "invalid_credentials",
            Self::MfaInvalid => "mfa_invalid",
            Self::RecentSignInRequired => "recent_sign_in_required",
            Self::SessionExpired => "session_expired",
            Self::CsrfRejected => "csrf_rejected",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::AlreadySetUp => "already_set_up",
            Self::SetupTokenInvalid => "setup_token_invalid",
            Self::NameTaken => "name_taken",
            Self::EmailTaken => "email_taken",
            Self::SignInRequired => "sign_in_required",
            Self::LastOwner => "last_owner",
            Self::ConfirmationMismatch => "confirmation_mismatch",
            Self::ProductionProtected => "production_protected",
            Self::ApprovalNotPending => "approval_not_pending",
            Self::MfaSetupRequired => "mfa_setup_required",
            Self::LastOperator => "last_operator",
            Self::AccountDisabled => "account_disabled",
            Self::AccountIsOperator => "account_is_operator",
            Self::ProjectSuspended => "project_suspended",
            Self::NodeNotDrained => "node_not_drained",
            Self::VariableManaged => "variable_managed",
            Self::DatabaseExists => "database_exists",
            Self::DatabaseBusy => "database_busy",
            Self::ImportInProgress => "import_in_progress",
            Self::ImportNotReady => "import_not_ready",
            Self::DatabaseNotReady => "database_not_ready",
            Self::DataApiNotReady => "data_api_not_ready",
            Self::DataApiChanged => "data_api_changed",
            Self::RotationInProgress => "rotation_in_progress",
            Self::QueryFailed => "query_failed",
            Self::ExtensionNotAllowed => "extension_not_allowed",
            Self::ExtensionInUse => "extension_in_use",
            Self::RestoreTargetOutOfRange => "restore_target_out_of_range",
            Self::RestoreArchMismatch => "restore_arch_mismatch",
            Self::ApprovalInvalid => "approval_invalid",
            Self::PaymentRequired => "payment_required",
            Self::CreditExhausted => "credit_exhausted",
            Self::WorkspacePendingDeletion => "workspace_pending_deletion",
            Self::ComputeNotReady => "compute_not_ready",
            Self::BuildsUnavailable => "builds_unavailable",
            Self::DeploymentInProgress => "deployment_in_progress",
            Self::DeploymentNotPromotable => "deployment_not_promotable",
            Self::NoRollbackTarget => "no_rollback_target",
            Self::ServiceNotRunning => "service_not_running",
            Self::TooManyCommands => "too_many_commands",
            Self::NoRoom => "no_room",
            Self::SandboxEnded => "sandbox_ended",
            Self::SandboxStarting => "sandbox_starting",
            Self::NoAddress => "no_address",
            Self::AgentOutdated => "agent_outdated",
            Self::OtherConsole => "other_console",
            Self::PreviewLimit => "preview_limit",
            Self::DomainTaken => "domain_taken",
            Self::SourceTooLarge => "source_too_large",
            Self::RepositoryNotLinked => "repository_not_linked",
            Self::GithubNotConfigured => "github_not_configured",
            Self::GithubStateInvalid => "github_state_invalid",
            Self::NotSupported => "not_supported",
            Self::TierLimitExceeded => "tier_limit_exceeded",
            Self::PlanRequired => "plan_required",
            Self::PlanLimit => "plan_limit",
            Self::Capacity => "capacity",
            Self::FreeActiveLimit => "free_active_limit",
            Self::MailQuotaExceeded => "mail_quota_exceeded",
            Self::MigrationChanged => "migration_changed",
            Self::MigrationLockTimeout => "migration_lock_timeout",
            Self::ComposeInvalid => "compose_invalid",
            Self::ComposeNotSupported => "compose_not_supported",
            Self::VolumeInUse => "volume_in_use",
            Self::BackupRunning => "backup_running",
            Self::DisksLost => "disks_lost",
            Self::AddonLimitReached => "addon_limit_reached",
            Self::AuthNotReady => "auth_not_ready",
            Self::AuthDisabled => "auth_disabled",
            Self::NotInPreview => "not_in_preview",
            Self::IssuerInUse => "issuer_in_use",
            Self::WebhookLimitReached => "webhook_limit_reached",
            Self::SessionAttributesTooLarge => "session_attributes_too_large",
            Self::BillingNotReady => "billing_not_ready",
            Self::LedgerNotEnabled => "ledger_not_enabled",
            Self::NoPaymentConnection => "no_payment_connection",
            Self::UserRequired => "user_required",
            Self::InsufficientBalance => "insufficient_balance",
            Self::IdempotencyKeyReused => "idempotency_key_reused",
            Self::ConnectionCheckFailed => "connection_check_failed",
            Self::SetInEnvironment => "set_in_environment",
            Self::DatabaseUnavailable => "database_unavailable",
            Self::JoinTokenInvalid => "join_token_invalid",
            Self::ClientCertificateRequired => "client_certificate_required",
            Self::CertificateExpired => "certificate_expired",
            Self::NodeRevoked => "node_revoked",
            Self::RateLimited => "rate_limited",
            Self::PayloadTooLarge => "payload_too_large",
            Self::DiskFull => "disk_full",
            Self::RequestTimeout => "request_timeout",
            Self::Overloaded => "overloaded",
            Self::QueryTooLarge => "query_too_large",
            Self::Internal => "internal",
        }
    }

    /// Code used when only an HTTP status is known (e.g. a router 405).
    pub fn for_status(status: StatusCode) -> Self {
        match status.as_u16() {
            401 => Self::Unauthenticated,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            409 => Self::Conflict,
            408 => Self::RequestTimeout,
            413 => Self::PayloadTooLarge,
            422 => Self::ValidationFailed,
            429 => Self::RateLimited,
            400..=499 => Self::BadRequest,
            _ => Self::Internal,
        }
    }
}

/// As much of a field's name goes into an answer: a key of an object comes from the request, and is as long as that
/// likes.
const FIELD_MAX: usize = 256;
/// So many fields one answer names, the first ones.
const ERRORS_MAX: usize = 100;

fn field_name(field: impl Into<String>) -> String {
    let field = field.into();
    if field.len() <= FIELD_MAX {
        return field;
    }
    format!("{}…", &field[..field.floor_char_boundary(FIELD_MAX)])
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub code: &'static str,
    /// `tier_limit`: the most the tier allows (`null`: no such value). `does_not_fit`: the
    /// largest value of the field that fits on the server now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<Option<i64>>,
    /// `does_not_fit` only: what the server is short of, `memory`, `cpu` or `disk`. For a disk, `limit` is how
    /// many bytes there are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<&'static str>,
}

impl FieldError {
    pub fn new(field: impl Into<String>, code: &'static str) -> Self {
        Self { field: field_name(field), code, limit: None, resource: None }
    }

    /// A value beyond what the service's tier allows.
    pub fn tier_limit(field: impl Into<String>, limit: Option<i64>) -> Self {
        Self { field: field_name(field), code: "tier_limit", limit: Some(limit), resource: None }
    }

    /// A change the server has no room for: short of `resource`; `limit` is the largest value of
    /// the field that fits now.
    pub fn does_not_fit(field: impl Into<String>, resource: &'static str, limit: i64) -> Self {
        Self { field: field_name(field), code: "does_not_fit", limit: Some(Some(limit)), resource: Some(resource) }
    }
}

/// What stands in the way of a compose file, or is worth knowing about it (`AppFinding`, apps.md).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AppFinding {
    /// The service's name in the file.
    pub service: Option<String>,
    /// A key of the file, `values.<NAME>`, `web` or `settings.<path>`.
    pub key: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub code: &'static str,
    pub message: String,
}

impl From<oxa_compose::Finding> for AppFinding {
    fn from(finding: oxa_compose::Finding) -> Self {
        let oxa_compose::Finding { service, key, place, code, message } = finding;
        let (line, column) = place.map(|place| (place.line, place.column)).unzip();
        Self { service, key, line, column, code: code.as_str(), message }
    }
}

/// Behind one pointer: every `Result` in the application carries a [`Problem`].
#[derive(Clone, Debug)]
pub struct Findings(Vec<AppFinding>);

/// Problem details carried in response extensions until `finalize` renders them.
#[derive(Clone, Debug)]
pub struct Problem {
    pub status: StatusCode,
    pub code: ErrorCode,
    pub detail: Option<String>,
    pub errors: Vec<FieldError>,
    /// `query_failed` only: the Postgres SQLSTATE and 1-based error position.
    pub sqlstate: Option<Box<str>>,
    /// `query_failed`: the error position; `insufficient_balance`: the
    /// balance the debit met. One field: every `Result` in the application
    /// carries this struct, and it must stay small.
    pub number: Option<i64>,
    /// `compose_invalid` and `compose_not_supported` only.
    pub findings: Option<Box<Findings>>,
}

/// `{API}/llms-full.txt`: every problem's `doc_url` points to the section
/// about its code. Set once, by the first router built.
static DOC_BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_doc_base(api_url: &str) {
    let _ = DOC_BASE.set(format!("{}/llms-full.txt", api_url.trim_end_matches('/')));
}

#[derive(Serialize)]
struct ProblemBody<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'a str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    doc_url: Option<String>,
    #[serde(skip_serializing_if = "<[FieldError]>::is_empty")]
    errors: &'a [FieldError],
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<&'a [AppFinding]>,
    request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sqlstate: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    position: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    balance: Option<i64>,
}

impl Problem {
    pub fn from_status(status: StatusCode) -> Self {
        Self {
            status,
            code: ErrorCode::for_status(status),
            detail: None,
            errors: Vec::new(),
            sqlstate: None,
            number: None,
            findings: None,
        }
    }

    pub fn to_json(&self, request_id: &str) -> Vec<u8> {
        let body = ProblemBody {
            kind: "about:blank",
            title: self.status.canonical_reason().unwrap_or("Error"),
            status: self.status.as_u16(),
            detail: self.detail.as_deref(),
            code: self.code.as_str(),
            doc_url: DOC_BASE.get().map(|base| format!("{base}#{}", self.code.as_str())),
            errors: &self.errors,
            findings: self.findings.as_deref().map(|findings| findings.0.as_slice()),
            request_id,
            sqlstate: self.sqlstate.as_deref(),
            position: self.number.filter(|_| self.code == ErrorCode::QueryFailed).and_then(|n| u32::try_from(n).ok()),
            balance: self.number.filter(|_| self.code == ErrorCode::InsufficientBalance),
        };
        // Serialising plain strings and integers cannot fail; fall back to a
        // minimal body rather than panicking.
        serde_json::to_vec(&body).unwrap_or_else(|_| br#"{"type":"about:blank","code":"internal"}"#.to_vec())
    }
}

#[derive(Debug)]
pub struct AppError {
    problem: Problem,
    retry_after: Option<u64>,
    /// No pool connection within the acquire timeout ([`PoolExhausted`]).
    pool_exhausted: bool,
}

/// Response extension of a `500` caused by an exhausted database pool. The
/// in-flight limiter turns it into `503 overloaded` for safe methods only:
/// an unsafe request may already have committed (a read after the commit
/// timed out), and the contract lets clients retry `503`s.
#[derive(Clone, Copy, Debug)]
pub struct PoolExhausted;

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(status: StatusCode, code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            problem: Problem {
                status,
                code,
                detail: Some(detail.into()),
                errors: Vec::new(),
                sqlstate: None,
                number: None,
                findings: None,
            },
            retry_after: None,
            pool_exhausted: false,
        }
    }

    /// Replaces the human-readable detail.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.problem.detail = Some(detail.into());
        self
    }

    fn bare(status: StatusCode, code: ErrorCode) -> Self {
        Self {
            problem: Problem {
                status,
                code,
                detail: None,
                errors: Vec::new(),
                sqlstate: None,
                number: None,
                findings: None,
            },
            retry_after: None,
            pool_exhausted: false,
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorCode::BadRequest, detail)
    }

    pub fn validation(mut errors: Vec<FieldError>) -> Self {
        errors.truncate(ERRORS_MAX);
        let mut err =
            Self::new(StatusCode::UNPROCESSABLE_ENTITY, ErrorCode::ValidationFailed, "One or more fields are invalid.");
        err.problem.errors = errors;
        err
    }

    /// `422 tier_limit_exceeded` naming each field beyond the tier.
    pub fn tier_limit(errors: Vec<FieldError>) -> Self {
        let mut err = Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::TierLimitExceeded,
            "The service's tier does not allow these values.",
        );
        err.problem.errors = errors;
        err
    }

    /// `422 compose_invalid` and `422 compose_not_supported`, with what in the file is meant.
    pub fn compose(code: ErrorCode, detail: impl Into<String>, findings: Vec<AppFinding>) -> Self {
        let mut err = Self::unprocessable(code, detail);
        err.problem.findings = Some(Box::new(Findings(findings)));
        err
    }

    /// `403 plan_required`: a field's value needs a larger plan (Pro).
    pub fn plan_required(field: &str) -> Self {
        let mut err = Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::PlanRequired,
            crate::lang::pick(
                "The workspace's plan does not allow this; upgrade to Pro.",
                "Paket workspace ini tidak mengizinkannya; tingkatkan ke Pro.",
            ),
        );
        err.problem.errors = vec![FieldError::new(field, "plan_required")];
        err
    }

    /// `403 plan_limit`: the workspace is at a limit of its plan; `detail`
    /// says which and what to do, in the caller's language.
    pub fn plan_limit(field: &str, detail: String) -> Self {
        let mut err = Self::new(StatusCode::FORBIDDEN, ErrorCode::PlanLimit, detail);
        err.problem.errors = vec![FieldError::new(field, "plan_limit")];
        err
    }

    /// `503 capacity`: the free tier is full right now; `detail` in the caller's language.
    pub fn capacity(detail: String) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Capacity, detail)
    }

    /// `409 free_active_limit`: starting another Free project would pass the account's
    /// active ones; the detail names them.
    pub fn free_active_limit(detail: String) -> Self {
        Self::new(StatusCode::CONFLICT, ErrorCode::FreeActiveLimit, detail)
    }

    /// `429 mail_quota_exceeded`: the email was not sent (platform::mail_quota).
    pub fn mail_quota(detail: String) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, ErrorCode::MailQuotaExceeded, detail)
    }

    pub fn field(field: impl Into<String>, code: &'static str) -> Self {
        Self::validation(vec![FieldError::new(field, code)])
    }

    pub fn unauthenticated() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::Unauthenticated, "Authentication is required.")
    }

    pub fn session_expired() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired, "The session is invalid or has expired.")
    }

    pub fn invalid_credentials() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::InvalidCredentials, "Invalid email or password.")
    }

    pub fn mfa_invalid() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::MfaInvalid, "The verification code is invalid.")
    }

    /// An action that outlives the session, without a sign-in or a confirmation in the last 10
    /// minutes (README "Recent sign-in").
    pub fn recent_sign_in_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::RecentSignInRequired,
            "Confirm it is you: sign in again or confirm within the last 10 minutes.",
        )
    }

    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorCode::Forbidden, "You are not allowed to perform this action.")
    }

    pub fn csrf_rejected() -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorCode::CsrfRejected, "Cross-site request rejected.")
    }

    pub fn mfa_setup_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::MfaSetupRequired,
            "Turn on two-step verification for your account before making changes.",
        )
    }

    pub fn join_token_invalid() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::JoinTokenInvalid, "The join token is invalid or has expired.")
    }

    pub fn client_certificate_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            ErrorCode::ClientCertificateRequired,
            "A client certificate issued by the fleet CA is required.",
        )
    }

    pub fn certificate_expired() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, ErrorCode::CertificateExpired, "The client certificate has expired.")
    }

    pub fn node_revoked() -> Self {
        Self::new(StatusCode::FORBIDDEN, ErrorCode::NodeRevoked, "This node has been removed from the fleet.")
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorCode::NotFound, "The resource does not exist.")
    }

    /// A part of the product this instance is not set up for
    /// (`Meta.features` does not name it).
    pub fn not_supported(part: &str) -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            ErrorCode::NotSupported,
            format!("This server is not set up for {part}."),
        )
    }

    /// `507 disk_full`: no room for what was asked to be stored.
    pub fn disk_full(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::INSUFFICIENT_STORAGE, ErrorCode::DiskFull, detail)
    }

    pub fn conflict(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, detail)
    }

    /// Says when it is worth trying again, in seconds.
    pub fn after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds.max(1));
        self
    }

    pub fn unprocessable(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code, detail)
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        let mut err =
            Self::new(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited, "Too many attempts, try again later.");
        err.retry_after = Some(retry_after_secs.max(1));
        err
    }

    /// `503 overloaded` with a jittered `Retry-After` (2–6 s), so clients
    /// that were turned away together do not come back together.
    pub fn overloaded() -> Self {
        let jitter = crate::crypto::random_array::<1>().map(|b| u64::from(b[0] % 5)).unwrap_or(2);
        let mut err = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "The server is busy; retry after the delay in Retry-After.",
        );
        err.retry_after = Some(2 + jitter);
        err
    }

    /// `503` while `oxa-analytics` cannot answer (down, or busy).
    pub fn analytics_unavailable(retry_after_secs: u64) -> Self {
        let mut err = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Overloaded,
            "Analytics cannot answer right now; retry after the delay in Retry-After.",
        );
        err.retry_after = Some(retry_after_secs.max(1));
        err
    }

    /// `422 query_failed` with the Postgres error (message, SQLSTATE, position).
    pub fn query_failed(message: impl Into<String>, sqlstate: impl Into<String>, position: Option<u32>) -> Self {
        let mut err = Self::unprocessable(ErrorCode::QueryFailed, message);
        err.problem.sqlstate = Some(sqlstate.into().into_boxed_str());
        err.problem.number = position.map(i64::from);
        err
    }

    pub fn database_not_ready(detail: impl Into<String>) -> Self {
        Self::conflict(ErrorCode::DatabaseNotReady, detail)
    }

    /// A ready database that does not open yet (the routers learn its route a moment after it is
    /// ready): `409 database_not_ready` with `Retry-After: 2`.
    pub fn database_not_reachable_yet() -> Self {
        let mut err = Self::database_not_ready("The database is not reachable yet; retry shortly.");
        err.retry_after = Some(2);
        err
    }

    /// The wait for a workspace's Workspace DB on the management API (auth.md
    /// "One answer for the wait"): `409 database_not_ready` with
    /// `Retry-After: 5` while it is being prepared, without it once it failed.
    pub fn workspace_db_not_ready(failed: bool) -> Self {
        if failed {
            return Self::database_not_ready("The workspace database failed; see its status on Workspace DB.");
        }
        let mut err = Self::database_not_ready("The workspace database is being prepared; retry shortly.");
        err.retry_after = Some(5);
        err
    }

    /// End-user sign-in is not configured on this instance (`AUTH_DOMAIN`,
    /// databases and compute).
    pub fn auth_not_ready() -> Self {
        Self::conflict(ErrorCode::AuthNotReady, "End-user sign-in is not set up on this server.")
    }

    pub fn auth_disabled() -> Self {
        Self::conflict(ErrorCode::AuthDisabled, "End-user sign-in is not enabled for this workspace.")
    }

    /// `403 not_in_preview`: a preview's secret key may not change what
    /// production reads (auth.md "The project's API host").
    pub fn not_in_preview() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            ErrorCode::NotInPreview,
            "A preview's key cannot change attributes or balances; use the production environment's key.",
        )
    }

    pub fn issuer_in_use() -> Self {
        Self::conflict(
            ErrorCode::IssuerInUse,
            "The sign-in host cannot change while the workspace has users: their sessions and passkeys belong to it.",
        )
    }

    /// Billing needs end-user sign-in on the instance and the billing schema
    /// in the workspace's Workspace DB.
    pub fn billing_not_ready() -> Self {
        Self::conflict(ErrorCode::BillingNotReady, "Billing is not ready for this workspace yet.")
    }

    pub fn ledger_not_enabled() -> Self {
        Self::conflict(ErrorCode::LedgerNotEnabled, "Balances are not turned on on this server.")
    }

    pub fn no_payment_connection() -> Self {
        Self::conflict(
            ErrorCode::NoPaymentConnection,
            "No payment connection is in effect for this environment's mode.",
        )
    }

    pub fn user_required() -> Self {
        Self::unprocessable(ErrorCode::UserRequired, "A guest can buy one-time products only: send `user_id`.")
    }

    /// `409 insufficient_balance` with the balance the debit met.
    pub fn insufficient_balance(balance: i64) -> Self {
        let mut err = Self::conflict(ErrorCode::InsufficientBalance, "The balance is too low for this debit.");
        err.problem.number = Some(balance);
        err
    }

    pub fn idempotency_key_reused() -> Self {
        Self::conflict(ErrorCode::IdempotencyKeyReused, "This Idempotency-Key was already used with other parameters.")
    }

    /// `422 connection_check_failed` with the provider's own message.
    pub fn connection_check_failed(message: impl Into<String>) -> Self {
        Self::unprocessable(ErrorCode::ConnectionCheckFailed, message)
    }

    /// `503 database_unavailable`: the Workspace DB did not answer; retry.
    pub fn database_unavailable() -> Self {
        let mut err = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::DatabaseUnavailable,
            "The workspace database is not reachable right now; retry shortly.",
        );
        err.retry_after = Some(2);
        err
    }

    pub fn database_busy() -> Self {
        Self::conflict(ErrorCode::DatabaseBusy, "Another restore or move of this database is in progress.")
    }

    pub fn approval_invalid() -> Self {
        Self::conflict(
            ErrorCode::ApprovalInvalid,
            "The approval is not valid for this request (unknown, not approved, used, older than 1 h, or for another \
             action, target or requester).",
        )
    }

    pub fn payload_too_large() -> Self {
        Self::bare(StatusCode::PAYLOAD_TOO_LARGE, ErrorCode::PayloadTooLarge)
    }

    /// `408`: the request's body was not whole within its deadline.
    pub fn request_timeout() -> Self {
        Self::bare(StatusCode::REQUEST_TIMEOUT, ErrorCode::RequestTimeout)
    }

    pub fn unsupported_media_type() -> Self {
        Self::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, ErrorCode::BadRequest, "Expected Content-Type: application/json.")
    }

    /// Logs the cause and returns an opaque 500 (no internals leak to clients).
    pub fn internal(cause: impl fmt::Display) -> Self {
        tracing::error!(error = %cause, "internal error");
        Self::bare(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal)
    }

    pub fn code(&self) -> ErrorCode {
        self.problem.code
    }

    /// No control-plane pool connection came within the acquire timeout.
    pub fn is_pool_timeout(&self) -> bool {
        self.pool_exhausted
    }

    /// Seconds of the `Retry-After` header, if the answer has one.
    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }

    pub fn status(&self) -> StatusCode {
        self.problem.status
    }

    pub fn detail(&self) -> Option<&str> {
        self.problem.detail.as_deref()
    }

    /// The problem document, where it is not the answer itself.
    pub fn to_json(&self, request_id: &str) -> Vec<u8> {
        self.problem.to_json(request_id)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.problem.status.as_u16(), self.problem.code.as_str())?;
        if let Some(detail) = &self.problem.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            // Every connection stayed busy for the whole acquire timeout
            // (Postgres stalls): summarized in the log, not one line each.
            sqlx::Error::PoolTimedOut => {
                crate::http::inflight::note_shed("database pool exhausted");
                let mut err = Self::bare(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::Internal);
                err.pool_exhausted = true;
                err
            }
            // The control database went away under the request (a restart,
            // a crash): temporary, so 503 with Retry-After, not 500.
            err if connection_lost(&err) => {
                tracing::warn!(error = %err, "control database connection lost");
                let mut lost = Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::DatabaseUnavailable,
                    "The database is restarting; retry shortly.",
                );
                lost.retry_after = Some(2);
                lost
            }
            err => Self::internal(format_args!("database: {err}")),
        }
    }
}

/// The connection was cut or refused (`57P01` admin shutdown, `57P02`
/// crash shutdown, `57P03` cannot connect now, I/O, a closed pool):
/// nothing about the request itself.
pub(crate) fn connection_lost(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(_) | sqlx::Error::PoolClosed | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(db) => matches!(db.code().as_deref(), Some("57P01" | "57P02" | "57P03")),
        sqlx::Error::Protocol(text) => text.contains("closed") || text.contains("unexpected end"),
        _ => false,
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let mut response = self.problem.status.into_response();
        if let Some(secs) = self.retry_after
            && let Ok(value) = http::HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert(http::header::RETRY_AFTER, value);
        }
        if self.problem.status == StatusCode::REQUEST_TIMEOUT {
            // The rest of the body would stand before the next request.
            let close = http::HeaderValue::from_static("close");
            response.headers_mut().insert(http::header::CONNECTION, close);
        }
        response.extensions_mut().insert(self.problem);
        if self.pool_exhausted {
            response.extensions_mut().insert(PoolExhausted);
        }
        response
    }
}

/// Check-violation helper: returns the violated constraint name.
pub fn check_violation(err: &sqlx::Error) -> Option<&str> {
    match err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => db.constraint(),
        _ => None,
    }
}

/// Unique-violation helper: returns the violated constraint name.
pub fn unique_violation(err: &sqlx::Error) -> Option<&str> {
    match err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => db.constraint(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_short_however_long_the_request() {
        let body = format!(r#"{{"a{}":5}}"#, "é".repeat(1 << 20));
        let key = crate::http::extract::parse_json::<std::collections::BTreeMap<String, String>>(body.as_bytes());
        let many = (0..20_000).map(|n| FieldError::new(format!("events[{n}]"), "invalid_value")).collect();
        for (err, named) in [(key.unwrap_err(), 1), (AppError::validation(many), ERRORS_MAX)] {
            assert_eq!(err.problem.errors.len(), named);
            assert!(err.problem.to_json("1").len() < 8 * 1024);
        }
    }

    #[test]
    fn what_stands_in_the_way_of_a_compose_file() {
        let finding = oxa_compose::Finding {
            service: Some("db".into()),
            key: None,
            place: Some(oxa_compose::Place { line: 3, column: 5 }),
            code: oxa_compose::Code::HostPath,
            message: "No folder of the server".into(),
        };
        let detail = "This file cannot be installed.";
        let err = AppError::compose(ErrorCode::ComposeNotSupported, detail, vec![finding.into()]);
        let body: serde_json::Value = serde_json::from_slice(&err.problem.to_json("1")).unwrap();
        assert_eq!((&body["code"], &body["status"]), (&"compose_not_supported".into(), &422.into()));
        let said = serde_json::json!([{ "service": "db", "key": null, "line": 3, "column": 5, "code": "host_path",
                                        "message": "No folder of the server" }]);
        assert_eq!(body["findings"], said);
        assert!(AppError::not_found().problem.to_json("1").windows(8).all(|w| w != b"findings"));
        // Every `Result` carries one.
        assert!(size_of::<AppError>() < 128, "{}", size_of::<AppError>());
    }

    #[test]
    fn a_cut_connection_is_a_temporary_503() {
        let io = sqlx::Error::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset"));
        let err = AppError::from(io);
        assert_eq!(err.problem.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.retry_after(), Some(2));
        let other = AppError::from(sqlx::Error::RowNotFound);
        assert_eq!(other.problem.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
}
