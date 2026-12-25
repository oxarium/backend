//! The import's report (migration.md, `ImportReport` in openapi.yaml):
//! what was read, what was written, and everything that was not carried
//! over with a reason. Lists are capped so the stored JSON stays small.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Entries kept per list (tables, failures, policies, variables …).
pub const LIST_MAX: usize = 1_000;
/// Characters kept of one server message or definition in the report.
pub const TEXT_MAX: usize = 300;

pub fn clip(text: &str) -> String {
    if text.chars().count() <= TEXT_MAX {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(TEXT_MAX - 1).collect();
    out.push('…');
    out
}

/// Pushes onto a capped list; sets `truncated` when full.
pub fn push<T>(list: &mut Vec<T>, truncated: &mut bool, item: T) {
    if list.len() < LIST_MAX {
        list.push(item);
    } else {
        *truncated = true;
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vercel: Option<VercelReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome: Option<super::biome::BiomeReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover: Option<CutoverReport>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DatabaseReport {
    pub schemas: Vec<String>,
    pub tables: Vec<TableReport>,
    /// Restored objects per kind.
    pub objects: BTreeMap<String, u64>,
    pub extensions: Vec<ExtensionReport>,
    pub rls: RlsReport,
    pub roles: Vec<RoleReport>,
    pub skipped: Vec<Skipped>,
    pub failed: Vec<Failed>,
    #[serde(default)]
    pub truncated: bool,
    /// The restore committed (a job taken over skips it).
    #[serde(default)]
    pub restored: bool,
    /// Stored just before the commit: a job taken over that finds the
    /// tables knows the commit went through and keeps these counts instead
    /// of restoring twice.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub committing: bool,
}

impl DatabaseReport {
    pub fn skip(&mut self, kind: &str, name: impl Into<String>, reason: impl Into<String>) {
        let item = Skipped { kind: kind.to_owned(), name: name.into(), reason: reason.into() };
        push(&mut self.skipped, &mut self.truncated, item);
    }

    pub fn fail(&mut self, kind: &str, name: impl Into<String>, error: &str) {
        let item = Failed { kind: kind.to_owned(), name: name.into(), error: clip(error) };
        push(&mut self.failed, &mut self.truncated, item);
    }

    pub fn count(&mut self, kind: &str) {
        *self.objects.entry(kind.to_owned()).or_default() += 1;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TableReport {
    pub schema: String,
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_read: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionReport {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub status: String,
    #[serde(default)]
    pub supabase: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RlsReport {
    pub tables: Vec<String>,
    pub policies: Vec<Policy>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub command: String,
    pub permissive: bool,
    pub roles: Vec<String>,
    pub using: Option<String>,
    pub with_check: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoleReport {
    pub source: String,
    pub mapped_to: String,
    pub grants: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Skipped {
    pub kind: String,
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failed {
    pub kind: String,
    pub name: String,
    pub error: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthReport {
    pub users: u64,
    pub importable: u64,
    pub with_password: u64,
    pub providers: BTreeMap<String, u64>,
    pub unsupported_providers: BTreeMap<String, u64>,
    pub skipped: BTreeMap<String, u64>,
    pub unsupported_hash: u64,
    /// Imported without password and identity: nothing at the source
    /// proved the address (docs/auth-parity.md section 7).
    #[serde(default)]
    pub unconfirmed: u64,
    /// Imported without password and identity: a second step guards the
    /// account at the source, and that does not come along.
    #[serde(default)]
    pub with_second_step: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VercelReport {
    pub project: Value,
    pub service: Value,
    pub variables: Vec<VariableReport>,
    pub domains: Vec<DomainReport>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VariableReport {
    pub key: String,
    pub targets: Vec<String>,
    pub status: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainReport {
    pub name: String,
    pub redirect: Option<String>,
    pub status: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Verification {
    pub passed: bool,
    pub checks: Vec<Check>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

/// Steps of a cutover already done (a retried job skips them).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CutoverReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome_users: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consents: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Value>,
}
