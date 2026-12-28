//! Domain vocabulary shared by every layer.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $text)] $variant),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value).ok_or_else(|| format!("unknown {} `{value}`", stringify!($name)))
            }
        }
    };
}

text_enum!(
    /// Workspace role, ordered by privilege (`Viewer < Developer < Admin < Owner`).
    Role { Viewer => "viewer", Developer => "developer", Admin => "admin", Owner => "owner" }
);

impl Role {
    fn rank(self) -> u8 {
        match self {
            Role::Viewer => 0,
            Role::Developer => 1,
            Role::Admin => 2,
            Role::Owner => 3,
        }
    }

    pub fn at_least(self, other: Role) -> bool {
        self.rank() >= other.rank()
    }

    /// Token scopes a member with this role may delegate (and keep using).
    pub fn grantable_scopes(self) -> ScopeSet {
        match self {
            Role::Viewer => ScopeSet::from_iter([
                Scope::ProjectsRead,
                Scope::VariablesRead,
                Scope::MembersRead,
                Scope::DatabasesRead,
                Scope::DeploymentsRead,
                Scope::AuthRead,
                Scope::BillingRead,
                Scope::MetricsRead,
            ]),
            Role::Developer => ScopeSet::from_iter([
                Scope::ProjectsRead,
                Scope::ProjectsWrite,
                Scope::VariablesRead,
                Scope::VariablesWrite,
                Scope::MembersRead,
                Scope::DatabasesRead,
                Scope::DatabasesWrite,
                Scope::DeploymentsRead,
                Scope::DeploymentsWrite,
                Scope::LogsRead,
                Scope::AuthRead,
                Scope::AuthWrite,
                Scope::BillingRead,
                Scope::BillingWrite,
                Scope::MetricsRead,
                Scope::ServicesExec,
                Scope::SandboxesRun,
            ]),
            Role::Admin | Role::Owner => ScopeSet::all(),
        }
    }
}

text_enum!(
    /// Node pools (fixed set in iteration 2).
    Pool {
        System => "system",
        Edge => "edge",
        DbFree => "db-free",
        DbPaid => "db-paid",
        Compute => "compute",
        Builder => "builder",
    }
);

impl Pool {
    /// Memory overcommit factor used by the scheduler.
    pub fn memory_overcommit(self) -> f64 {
        match self {
            Pool::DbFree => 4.0,
            Pool::Compute => 2.0,
            _ => 1.0,
        }
    }

    /// CPU overcommit factor: 4.0 on a `system` node (a single server shares CPU by weight, and
    /// every instance keeps its own limit), never elsewhere (fleet-protocol.md "Scheduler").
    pub fn cpu_overcommit(self) -> f64 {
        if self == Pool::System { 4.0 } else { 1.0 }
    }

    /// Memory a node of this pool keeps for what runs outside the placed instances: on a
    /// `system` node the platform itself, the built-in routers included. An agent that says what
    /// its containers may hold together keeps more, and what is new gets what it says.
    pub fn reserve_bytes(self) -> i64 {
        if self == Pool::System { crate::fleet::scheduler::SYSTEM_RESERVE_BYTES } else { 0 }
    }

    /// What may be placed on nodes of this pool that have `cpu_millis` in all and `memory_bytes`
    /// for instances (`nodes.placeable_memory_bytes`): `(cpu, memory)`. The one capacity rule of
    /// the scheduler, the controllers, the fleet summary, the free tier's check and the autoscaler.
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    pub fn placeable(self, cpu_millis: i64, memory_bytes: i64) -> (i64, i64) {
        // Capacities are far below 2^53: the float round trip is exact enough.
        let memory = memory_bytes.max(0) as f64 * self.memory_overcommit();
        ((cpu_millis.max(0) as f64 * self.cpu_overcommit()) as i64, memory as i64)
    }
}

text_enum!(
    /// Node lifecycle status (set by operators; `joining` → `ready` on the first report).
    NodeStatus { Joining => "joining", Ready => "ready", Cordoned => "cordoned", Draining => "draining", Removed => "removed" }
);

text_enum!(
    /// Derived from the age of the last report.
    NodeHealth { Healthy => "healthy", Suspect => "suspect", Down => "down", Unknown => "unknown" }
);

text_enum!(
    /// Instance state as reported by the agent (`lost` is only shown, never stored).
    InstanceState {
        Pending => "pending",
        Pulling => "pulling",
        Starting => "starting",
        Running => "running",
        Stopping => "stopping",
        Stopped => "stopped",
        Failed => "failed",
        Lost => "lost",
        Sleeping => "sleeping",
    }
);

text_enum!(
    OperationState { Pending => "pending", Running => "running", Succeeded => "succeeded", Failed => "failed" }
);

impl OperationState {
    pub fn is_final(self) -> bool {
        matches!(self, OperationState::Succeeded | OperationState::Failed)
    }
}

text_enum!(
    Scope {
        ProjectsRead => "projects:read",
        ProjectsWrite => "projects:write",
        VariablesRead => "variables:read",
        VariablesWrite => "variables:write",
        ApprovalsRead => "approvals:read",
        AuditRead => "audit:read",
        MembersRead => "members:read",
        DatabasesRead => "databases:read",
        DatabasesWrite => "databases:write",
        DeploymentsRead => "deployments:read",
        DeploymentsWrite => "deployments:write",
        LogsRead => "logs:read",
        AuthRead => "auth:read",
        AuthWrite => "auth:write",
        BillingRead => "billing:read",
        BillingWrite => "billing:write",
        MetricsRead => "metrics:read",
        ServicesExec => "services:exec",
        SandboxesRun => "sandboxes:run",
    }
);

impl Scope {
    fn bit(self) -> u32 {
        match self {
            Scope::ProjectsRead => 1,
            Scope::ProjectsWrite => 1 << 1,
            Scope::VariablesRead => 1 << 2,
            Scope::VariablesWrite => 1 << 3,
            Scope::ApprovalsRead => 1 << 4,
            Scope::AuditRead => 1 << 5,
            Scope::MembersRead => 1 << 6,
            Scope::DatabasesRead => 1 << 7,
            Scope::DatabasesWrite => 1 << 8,
            Scope::DeploymentsRead => 1 << 9,
            Scope::DeploymentsWrite => 1 << 10,
            Scope::LogsRead => 1 << 11,
            Scope::AuthRead => 1 << 12,
            Scope::AuthWrite => 1 << 13,
            Scope::BillingRead => 1 << 14,
            Scope::BillingWrite => 1 << 15,
            Scope::MetricsRead => 1 << 16,
            Scope::ServicesExec => 1 << 17,
            Scope::SandboxesRun => 1 << 18,
        }
    }
}

/// Small bitset of scopes (in memory only: tokens store scope names).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeSet(u32);

impl ScopeSet {
    pub fn all() -> Self {
        Scope::ALL.iter().copied().collect()
    }

    pub fn contains(self, scope: Scope) -> bool {
        self.0 & scope.bit() != 0
    }

    pub fn is_subset_of(self, other: ScopeSet) -> bool {
        self.0 & !other.0 == 0
    }

    pub fn intersect(self, other: ScopeSet) -> ScopeSet {
        ScopeSet(self.0 & other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn to_vec(self) -> Vec<Scope> {
        Scope::ALL.iter().copied().filter(|s| self.contains(*s)).collect()
    }

    pub fn to_strings(self) -> Vec<String> {
        self.to_vec().into_iter().map(|s| s.as_str().to_owned()).collect()
    }

    /// The narrowest role whose grantable scopes cover this set (reported as
    /// `Workspace.role` for tokens).
    pub fn implied_role(self) -> Role {
        [Role::Viewer, Role::Developer, Role::Admin]
            .into_iter()
            .find(|role| self.is_subset_of(role.grantable_scopes()))
            .unwrap_or(Role::Owner)
    }
}

impl FromIterator<Scope> for ScopeSet {
    fn from_iter<I: IntoIterator<Item = Scope>>(iter: I) -> Self {
        ScopeSet(iter.into_iter().fold(0, |acc, s| acc | s.bit()))
    }
}

impl TryFrom<Vec<String>> for ScopeSet {
    type Error = String;
    /// A name that this version does not know gives no right. A token has one after a step back from the version that
    /// made it, and keeps its others.
    fn try_from(values: Vec<String>) -> Result<Self, Self::Error> {
        Ok(values.iter().filter_map(|v| Scope::parse(v)).collect())
    }
}

impl Serialize for ScopeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.to_vec())
    }
}

text_enum!(ActorType { Account => "account", Token => "token", System => "system" });

text_enum!(EnvironmentKind { Production => "production", Preview => "preview" });

// The operation that a server gets for a command in a container: a command itself, or a terminal. In a sandbox also
// what asks one for its output so far or ends it, and a file on its way in or out.
text_enum!(CommandKind { Exec => "instance.exec", Control => "sandbox.command", File => "sandbox.file" });

// What a new preview gets of an add-on: one like it, or none (addons.md).
text_enum!(AddonPreviews { Own => "own", None => "none" });

text_enum!(ApprovalStatus { Pending => "pending", Approved => "approved", Rejected => "rejected", Expired => "expired" });

text_enum!(
    ApprovalAction {
        VariableSet => "variable.set",
        VariableDelete => "variable.delete",
        DatabaseCreate => "database.create",
        DatabaseBackup => "database.backup",
        DatabaseRestore => "database.restore",
        DatabaseCredentialsRotate => "database.credentials_rotate",
        DatabaseExtensionAdd => "database.extension_add",
        DatabaseExtensionRemove => "database.extension_remove",
        DatabaseSession => "database.session",
        DatabaseQuery => "database.query",
        DatabaseMigration => "database.migration",
        DeploymentRelease => "deployment.release",
        ServiceUpdate => "service.update",
        ServiceRemove => "service.remove",
        ServiceRun => "service.run",
        ServiceExec => "service.exec",
        UserBan => "user.ban",
        UserUnban => "user.unban",
        BillingConnection => "billing.connection",
        BillingProduct => "billing.product",
        BillingEntitlement => "billing.entitlement",
        LedgerAdjust => "ledger.adjust",
        MigrationCutover => "migration.cutover",
        AppBackup => "app.backup",
        AppRestore => "app.restore",
        AppBackupSettings => "app.backup_settings",
        AuthPasskeys => "auth.passkeys",
        DataApiUpdate => "data_api.update",
        AddonAdd => "addon.add",
        AddonChange => "addon.change",
        AddonRemove => "addon.remove",
    }
);

impl ApprovalAction {
    /// A token's money writes (billing.md "Approvals of a token's money writes").
    pub fn is_money(self) -> bool {
        matches!(
            self,
            ApprovalAction::LedgerAdjust
                | ApprovalAction::BillingConnection
                | ApprovalAction::BillingProduct
                | ApprovalAction::BillingEntitlement
        )
    }

    /// Approving these outlives the approver's session (README "Recent sign-in"): a credential
    /// that stays valid, ways in that work no more, data that opens.
    pub fn needs_recent_sign_in(self) -> bool {
        matches!(
            self,
            ApprovalAction::DatabaseCredentialsRotate | ApprovalAction::AuthPasskeys | ApprovalAction::DataApiUpdate
        )
    }

    /// Approving these runs nothing: the requester retries with `X-Approval-Id`.
    pub fn is_retry_gated(self) -> bool {
        matches!(
            self,
            ApprovalAction::DatabaseSession
                | ApprovalAction::DatabaseQuery
                | ApprovalAction::DatabaseMigration
                | ApprovalAction::ServiceExec
        )
    }
}

impl ApprovalAction {
    /// `deployment.*` and `service.*`: applied by [`crate::service::compute`].
    pub fn is_compute(self) -> bool {
        matches!(
            self,
            ApprovalAction::DeploymentRelease
                | ApprovalAction::ServiceUpdate
                | ApprovalAction::ServiceRemove
                | ApprovalAction::ServiceRun
                | ApprovalAction::ServiceExec
        )
    }
}

text_enum!(ServiceKind { Web => "web", Api => "api", Worker => "worker", Cron => "cron" });

impl ServiceKind {
    /// Reachable over HTTP (public hostname and `<name>.internal`).
    pub fn routed(self) -> bool {
        matches!(self, ServiceKind::Web | ServiceKind::Api)
    }

    /// Release order (compute.md "Release"): workers and cron, then api, then web.
    pub fn release_rank(self) -> u8 {
        match self {
            ServiceKind::Worker | ServiceKind::Cron => 0,
            ServiceKind::Api => 1,
            ServiceKind::Web => 2,
        }
    }
}

text_enum!(
    /// Who has made a service: somebody by hand, the project's `oxarium.toml`, or its first build, because nobody has
    /// named one. It says which builds have it (compute.md "A file speaks for its own version").
    ServiceMaker { Person => "person", File => "file", Build => "build" }
);

text_enum!(ServiceTier { Free => "free", Paid => "paid" });

text_enum!(
    DeploymentStatus {
        AwaitingUpload => "awaiting_upload",
        Queued => "queued",
        Building => "building",
        Planned => "planned",
        AwaitingApproval => "awaiting_approval",
        Migrating => "migrating",
        Releasing => "releasing",
        Ready => "ready",
        Failed => "failed",
        Canceled => "canceled",
        Superseded => "superseded",
    }
);

impl DeploymentStatus {
    pub fn is_final(self) -> bool {
        matches!(
            self,
            DeploymentStatus::Ready
                | DeploymentStatus::Failed
                | DeploymentStatus::Canceled
                | DeploymentStatus::Superseded
        )
    }

    /// Before `migrating`: may still be canceled or superseded.
    pub fn is_cancelable(self) -> bool {
        matches!(
            self,
            DeploymentStatus::AwaitingUpload
                | DeploymentStatus::Queued
                | DeploymentStatus::Building
                | DeploymentStatus::Planned
                | DeploymentStatus::AwaitingApproval
        )
    }
}

text_enum!(
    /// `apps` is the one Postgres of a workspace's apps from compose files (contract apps.md).
    DatabaseKind { Project => "project", Workspace => "workspace", Apps => "apps" }
);

text_enum!(DatabaseTier { Free => "free", Paid => "paid" });

impl DatabaseTier {
    pub fn pool(self) -> Pool {
        match self {
            DatabaseTier::Free => Pool::DbFree,
            DatabaseTier::Paid => Pool::DbPaid,
        }
    }
}

text_enum!(
    /// `sleeping` is derived from the serving instance; the rest is stored.
    DatabaseStatus {
        Provisioning => "provisioning",
        Ready => "ready",
        Sleeping => "sleeping",
        Restoring => "restoring",
        Moving => "moving",
        Failed => "failed",
        Deleting => "deleting",
    }
);

text_enum!(
    /// Tenant roles inside a database (`project_<ref>` roles are Workspace DB only).
    DbRole { App => "app", Migration => "migration", Readonly => "readonly" }
);

text_enum!(
    /// Extensions tenants may install (DB-11).
    Extension {
        Vector => "vector",
        PgStatStatements => "pg_stat_statements",
        Pgcrypto => "pgcrypto",
        Citext => "citext",
        PgTrgm => "pg_trgm",
    }
);

/// Who did something. Stored denormalised so names survive deletions.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Actor {
    #[serde(rename = "type")]
    pub kind: ActorType,
    pub id: Option<Uuid>,
    pub name: String,
}

impl Actor {
    pub fn account(id: Uuid, name: &str) -> Self {
        Self { kind: ActorType::Account, id: Some(id), name: name.to_owned() }
    }

    pub fn token(id: Uuid, name: &str) -> Self {
        Self { kind: ActorType::Token, id: Some(id), name: name.to_owned() }
    }

    pub fn system() -> Self {
        Self { kind: ActorType::System, id: None, name: "system".to_owned() }
    }

    /// Rebuilds an actor from its stored columns.
    pub fn from_columns(kind: &str, id: Option<Uuid>, name: String) -> Self {
        Self { kind: ActorType::parse(kind).unwrap_or(ActorType::System), id, name }
    }
}

/// RFC 3339 UTC timestamps.
pub mod rfc3339 {
    pub use time::serde::rfc3339::*;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_order() {
        assert!(Role::Owner.at_least(Role::Admin));
        assert!(Role::Admin.at_least(Role::Admin));
        assert!(!Role::Developer.at_least(Role::Admin));
        assert!(Role::Viewer.at_least(Role::Viewer));
    }

    #[test]
    fn scopes() {
        let dev = Role::Developer.grantable_scopes();
        assert!(dev.contains(Scope::VariablesWrite));
        assert!(!dev.contains(Scope::AuditRead));
        let set: ScopeSet = [Scope::AuditRead].into_iter().collect();
        assert!(!set.is_subset_of(dev));
        assert_eq!(set.implied_role(), Role::Admin);
        assert_eq!(ScopeSet::from_iter([Scope::VariablesWrite]).implied_role(), Role::Developer);
        assert_eq!(ScopeSet::from_iter([Scope::ProjectsRead, Scope::AuditRead]).implied_role(), Role::Admin);
        assert_eq!(ScopeSet::from_iter([]).implied_role(), Role::Viewer);
        assert_eq!(ScopeSet::try_from(vec!["projects:read".to_owned()]).map(|s| s.implied_role()), Ok(Role::Viewer));
        let of_later = vec!["root".to_owned(), "projects:read".to_owned()];
        assert_eq!(ScopeSet::try_from(of_later).map(ScopeSet::to_vec), Ok(vec![Scope::ProjectsRead]));
        assert_eq!(ScopeSet::all().to_vec().len(), 19);
        assert!(Role::Viewer.grantable_scopes().contains(Scope::DeploymentsRead));
        assert!(!Role::Viewer.grantable_scopes().contains(Scope::LogsRead));
        assert!(Role::Developer.grantable_scopes().contains(Scope::DeploymentsWrite));
        assert!(Role::Viewer.grantable_scopes().contains(Scope::DatabasesRead));
        assert!(!Role::Viewer.grantable_scopes().contains(Scope::DatabasesWrite));
        assert_eq!(ScopeSet::from_iter([Scope::DatabasesWrite]).implied_role(), Role::Developer);
    }
}
