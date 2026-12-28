//! Business rules. Every public function authorizes through
//! [`crate::policy`], performs multi-step changes in one transaction and
//! writes the matching audit event inside that same transaction.

pub mod accounts;
pub mod addon_names;
pub mod addon_variables;
pub mod addons;
pub mod admin;
pub mod admin_console;
pub mod agents_md;
pub mod alerts;
pub mod analytics;
pub mod analytics_annotations;
pub mod analytics_delivery;
pub mod analytics_shards;
pub mod analytics_v2;
pub mod app_backups;
pub mod app_builds;
pub mod app_databases;
pub mod app_restores;
pub mod approvals;
pub mod apps;
pub mod attributes;
pub mod audit;
pub mod auth;
pub mod billing;
pub mod commands;
pub mod compute;
pub mod console_signin;
pub mod data_api;
pub mod data_api_metrics;
pub mod data_report;
pub mod data_revocations;
pub mod data_snapshot;
pub mod data_workload;
pub mod databases;
pub mod deployments;
pub mod disk_restores;
pub mod disks;
pub mod domains;
pub mod enduser_auth;
pub mod enduser_providers;
pub mod environments;
pub mod git;
pub mod github;
pub mod imports;
pub mod instance_settings;
pub mod invitations;
pub mod leaving;
pub mod ledgers;
pub mod logs;
pub mod me;
pub mod members;
pub mod previews;
pub mod project_app;
pub mod project_passkeys;
pub mod projects;
pub mod registry;
pub mod repository;
pub mod sandbox_commands;
pub mod sandbox_files;
pub mod sandbox_ports;
pub mod sandbox_runs;
pub mod sandboxes;
pub mod service_metrics;
pub mod settings;
pub mod terminals;
pub mod tokens;
pub mod users;
pub mod variables;
pub mod webhooks;
pub mod workspace_summary;
pub mod workspaces;

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::domain::Actor;
use crate::principal::Caller;
use crate::repo::audit::{NewEvent, Resource};

/// Request metadata for unauthenticated endpoints.
#[derive(Clone, Debug, Default)]
pub struct ClientMeta {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    /// The request's `X-Change-Reason` (already normalized), set by the HTTP
    /// layer for the duration of one request.
    static CHANGE_REASON: Option<Arc<str>>;
    /// The request's `X-Agent-Name` / `X-Agent-Prompt` (AG-05).
    static AGENT_NOTE: Option<Arc<AgentNote>>;
}

/// Who the agent is and what asked for the change, as the agent said (AG-05).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentNote {
    pub agent: Option<String>,
    pub prompt: Option<String>,
}

/// Maximum lengths, in characters.
pub const AGENT_NAME_MAX: usize = 100;
pub const AGENT_PROMPT_MAX: usize = 2000;

/// Runs `future` with `note` merged into everything it audits.
pub async fn with_agent_note<F: Future>(note: Option<Arc<AgentNote>>, future: F) -> F::Output {
    AGENT_NOTE.scope(note, future).await
}

/// The agent note of the current request, if one was sent.
pub fn agent_note() -> Option<Arc<AgentNote>> {
    AGENT_NOTE.try_with(Clone::clone).ok().flatten()
}

/// `work` with the change reason and agent note of the current request,
/// wherever it runs (a task of its own does not see the request's
/// task-locals).
pub fn carried<F: Future>(work: F) -> impl Future<Output = F::Output> {
    let reason = CHANGE_REASON.try_with(Clone::clone).ok();
    let note = AGENT_NOTE.try_with(Clone::clone).ok();
    async move {
        match (reason, note) {
            (Some(reason), Some(note)) => CHANGE_REASON.scope(reason, AGENT_NOTE.scope(note, work)).await,
            (Some(reason), None) => CHANGE_REASON.scope(reason, work).await,
            (None, Some(note)) => AGENT_NOTE.scope(note, work).await,
            (None, None) => work.await,
        }
    }
}

/// Runs `future` with `reason` as the change reason of everything it audits.
pub async fn with_change_reason<F: Future>(reason: Option<Arc<str>>, future: F) -> F::Output {
    CHANGE_REASON.scope(reason, future).await
}

/// The change reason of the current request, if one was sent.
pub fn change_reason() -> Option<Arc<str>> {
    CHANGE_REASON.try_with(Clone::clone).ok().flatten()
}

/// Maximum length of a change reason, in characters.
pub const CHANGE_REASON_MAX: usize = 500;

/// Normalizes an `X-Change-Reason` value: UTF-8, control characters
/// stripped, trimmed, at most 500 characters. `Ok(None)` when empty.
pub fn normalize_change_reason(raw: &[u8]) -> Result<Option<String>, &'static str> {
    normalize_note(raw, CHANGE_REASON_MAX)
}

/// The reason's rules with another length: UTF-8, control characters
/// stripped, trimmed, at most `max` characters; `Ok(None)` when empty.
pub fn normalize_note(raw: &[u8], max: usize) -> Result<Option<String>, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid_format")?;
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max {
        return Err("too_long");
    }
    Ok(Some(trimmed.to_owned()))
}

/// Who/where for audit events of one request.
pub struct AuditCtx {
    pub actor: Actor,
    pub ip: Option<String>,
    /// `X-Change-Reason` of the request, recorded as `metadata.reason`.
    pub reason: Option<Arc<str>>,
}

impl AuditCtx {
    pub fn new(actor: Actor, ip: Option<IpAddr>) -> Self {
        Self { actor, ip: ip.map(|ip| ip.to_string()), reason: change_reason() }
    }

    /// Background jobs: system actor, no address, no reason.
    pub fn system() -> Self {
        Self { actor: Actor::system(), ip: None, reason: None }
    }

    pub fn from_caller(caller: &Caller) -> Self {
        Self::new(caller.actor(), caller.ip)
    }

    pub fn event(&self, workspace_id: Option<Uuid>, action: &'static str) -> NewEvent<'_> {
        NewEvent {
            workspace_id,
            actor: &self.actor,
            action,
            resource: None,
            project_id: None,
            ip: self.ip.as_deref(),
            metadata: Value::Object(serde_json::Map::new()),
            reason: self.reason.as_deref(),
        }
    }
}

impl<'a> NewEvent<'a> {
    pub fn resource(mut self, resource: Resource<'a>) -> Self {
        self.resource = Some(resource);
        self
    }

    pub fn project(mut self, project_id: Uuid) -> Self {
        self.project_id = Some(project_id);
        self
    }

    /// The project when there is one (workspace-level approvals have none).
    pub fn maybe_project(mut self, project_id: Option<Uuid>) -> Self {
        self.project_id = project_id;
        self
    }

    pub fn meta(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn change_reason_normalization() {
        assert_eq!(normalize_change_reason(b"  fix \x07prod\r\n "), Ok(Some("fix prod".to_owned())));
        assert_eq!(normalize_change_reason(b" \t "), Ok(None));
        assert_eq!(normalize_change_reason(&[0xff, 0xfe]), Err("invalid_format"));
        let long = "\u{e9}".repeat(500);
        assert_eq!(normalize_change_reason(long.as_bytes()).map(|r| r.map(|s| s.chars().count())), Ok(Some(500)));
        assert_eq!(normalize_change_reason("x".repeat(501).as_bytes()), Err("too_long"));
    }
}
