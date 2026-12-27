//! Thin HTTP handlers: extract, call one service function, shape the response.

pub mod addons;
pub mod admin;
pub mod admin_console;
pub mod agents;
pub mod alerts;
pub mod analytics;
pub mod analytics_delivery;
pub mod app_backups;
pub mod app_catalogue;
pub mod approvals;
pub mod apps;
pub mod attributes;
pub mod auth;
pub mod billing;
pub mod commands;
pub mod compute;
pub mod data_api;
pub mod databases;
pub mod enduser;
pub mod files;
pub mod github;
pub mod imports;
pub mod instance;
pub mod ledgers;
pub mod me;
pub mod platform;
pub mod projects;
pub mod repository;
pub mod sandboxes;
pub mod status;
pub mod system;
pub mod users;
pub mod webhooks;
pub mod workspaces;

use serde::Deserialize;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::validation::{PageRequest, Validator};

/// Path ids that are not UUIDs cannot name an existing resource.
pub fn path_id(raw: &str) -> AppResult<Uuid> {
    Uuid::try_parse(raw).map_err(|_| AppError::not_found())
}

#[derive(Debug, Default, Deserialize)]
pub struct PageQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
}

impl PageQuery {
    pub fn parse(&self, v: &mut Validator) -> PageRequest {
        PageRequest::parse(v, self.limit.as_deref(), self.cursor.as_deref())
    }
}
