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
            Role::Viewer => ScopeSet::from_iter([Scope::ProjectsRead, Scope::VariablesRead, Scope::MembersRead]),
            Role::Developer => ScopeSet::from_iter([
                Scope::ProjectsRead,
                Scope::ProjectsWrite,
                Scope::VariablesRead,
                Scope::VariablesWrite,
                Scope::MembersRead,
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
    /// Memory overcommit factor used by the scheduler (CPU is never overcommitted).
    pub fn memory_overcommit(self) -> f64 {
        match self {
            Pool::DbFree => 4.0,
            _ => 1.0,
        }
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
    }
);

impl Scope {
    fn bit(self) -> u8 {
        match self {
            Scope::ProjectsRead => 1,
            Scope::ProjectsWrite => 1 << 1,
            Scope::VariablesRead => 1 << 2,
            Scope::VariablesWrite => 1 << 3,
            Scope::ApprovalsRead => 1 << 4,
            Scope::AuditRead => 1 << 5,
            Scope::MembersRead => 1 << 6,
        }
    }
}

/// Small bitset of scopes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeSet(u8);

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
    fn try_from(values: Vec<String>) -> Result<Self, Self::Error> {
        values.iter().map(|v| Scope::parse(v).ok_or_else(|| format!("unknown scope `{v}`"))).collect()
    }
}

impl Serialize for ScopeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.to_vec())
    }
}

text_enum!(ActorType { Account => "account", Token => "token", System => "system" });

text_enum!(EnvironmentKind { Production => "production", Preview => "preview" });

text_enum!(ApprovalStatus { Pending => "pending", Approved => "approved", Rejected => "rejected", Expired => "expired" });

text_enum!(ApprovalAction { VariableSet => "variable.set", VariableDelete => "variable.delete" });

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
        assert!(ScopeSet::try_from(vec!["root".to_owned()]).is_err());
        assert_eq!(ScopeSet::all().to_vec().len(), 7);
    }
}
