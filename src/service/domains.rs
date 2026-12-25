//! Custom domains of an environment's services (compute.md "Hostnames,
//! domains and TLS"). Adding and removing: admins; on production humans
//! only, on previews also tokens with `deployments:write`.

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::domains::{
    TXT_PREFIX, TXT_VALUE_PREFIX, check_dns, default_hostname, edge_addresses, is_hostname, revoke,
};
use crate::compute::{ensure_enabled, hostnames, routes};
use crate::crypto::new_opaque_token;
use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::domains::{DomainRow, NewDomain};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::environments::environment_access;
use crate::state::AppState;

const MAX_PER_ENVIRONMENT: i64 = 20;
/// `POST …/verify` at most this often per domain.
const VERIFY_EVERY_S: i64 = 10;
/// After the CA failed a domain, `/verify` starts a new order at most this often: the
/// account's order budget is shared by every tenant (compute.md "Budget").
const REISSUE_EVERY_S: i64 = 3600;

#[derive(Debug, Serialize)]
pub struct DnsRecord {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    pub value: String,
    pub purpose: &'static str,
    pub found: bool,
}

#[derive(Debug, Serialize)]
pub struct Domain {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Uuid,
    pub hostname: String,
    pub kind: &'static str,
    pub status: String,
    pub status_message: Option<String>,
    pub redirect_to: Option<String>,
    pub dns_records: Vec<DnsRecord>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub certificate_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub checked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateDomainRequest {
    pub hostname: Option<String>,
    pub service_id: Option<String>,
    pub redirect_to: Option<String>,
}

fn present(state: &AppState, row: DomainRow, edge: &[String]) -> Domain {
    let mut dns_records = vec![DnsRecord {
        kind: "TXT",
        name: format!("{TXT_PREFIX}{}", row.hostname),
        value: format!("{TXT_VALUE_PREFIX}{}", row.verification_token),
        purpose: "ownership",
        found: row.txt_found,
    }];
    // An apex cannot carry a CNAME: it points at the edge addresses.
    if row.hostname.split('.').count() == 2 && !edge.is_empty() {
        for address in edge {
            dns_records.push(DnsRecord {
                kind: if address.contains(':') { "AAAA" } else { "A" },
                name: row.hostname.clone(),
                value: address.clone(),
                purpose: "routing",
                found: row.routing_found,
            });
        }
    } else {
        dns_records.push(DnsRecord {
            kind: "CNAME",
            name: row.hostname.clone(),
            value: default_hostname(state, &row),
            purpose: "routing",
            found: row.routing_found,
        });
    }
    Domain {
        id: row.id,
        environment_id: row.environment_id,
        service_id: row.service_id,
        hostname: row.hostname,
        kind: "custom",
        status: row.status,
        status_message: row.status_message,
        redirect_to: row.redirect_to,
        dns_records,
        certificate_expires_at: row.certificate_expires_at,
        checked_at: row.checked_at,
        created_at: row.created_at,
    }
}

fn require_write(access: &Access, kind: EnvironmentKind, project_id: Uuid) -> AppResult<()> {
    let action = match kind {
        EnvironmentKind::Production => Action::DomainWriteProduction,
        EnvironmentKind::Preview => Action::DomainWrite,
    };
    access.require_in_project(action, project_id)
}

async fn domain_access(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<(DomainRow, Access)> {
    let row = repo::domains::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let access = crate::policy::workspace_access(&state.db, &caller.principal, row.workspace_id).await?;
    access.ensure_project_visible(row.project_id)?;
    Ok((row, access))
}

/// Default hostnames first, then the custom domains by name.
pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<Domain>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    let apps_domain = state.config.compute.apps_domain.as_deref().unwrap_or_default();
    let project = repo::projects::get(&state.db, env.project_id).await?.ok_or_else(AppError::not_found)?;
    let mut out = Vec::new();
    for (runtime_id, service_id, name, created_at) in repo::domains::default_hosts(&state.db, env.id).await? {
        out.push(Domain {
            // The service's id in this environment (also its id for the routers).
            id: runtime_id,
            environment_id: env.id,
            service_id,
            hostname: hostnames::hostname(&name, &env.name, env.kind, &project.project_ref, apps_domain),
            kind: "default",
            status: "active".to_owned(),
            status_message: None,
            redirect_to: None,
            dns_records: Vec::new(),
            certificate_expires_at: None,
            checked_at: None,
            created_at,
        });
    }
    let edge = edge_addresses(state).await?;
    out.extend(repo::domains::of_environment(&state.db, env.id).await?.into_iter().map(|d| present(state, d, &edge)));
    Ok(out)
}

fn domain_taken() -> AppError {
    AppError::conflict(ErrorCode::DomainTaken, "This hostname is already in use on this instance.")
}

pub async fn create(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    req: CreateDomainRequest,
) -> AppResult<Domain> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    require_write(&access, env.kind, env.project_id)?;
    ensure_enabled(state)?;
    let apps_domain = state.config.compute.apps_domain.as_deref().unwrap_or_default();
    let under =
        |name: &str, parent: &str| !parent.is_empty() && (name == parent || name.ends_with(&format!(".{parent}")));
    let mut errors = Vec::new();
    let hostname = match req.hostname.as_deref() {
        None => {
            errors.push(FieldError::new("hostname", "required"));
            None
        }
        Some(h) if !is_hostname(h) => {
            errors.push(FieldError::new("hostname", "invalid_format"));
            None
        }
        // Names of the instance itself are never a tenant's.
        Some(h)
            if under(h, apps_domain)
                || state.config.compute.registry_host.as_deref().is_some_and(|r| r.split(':').next() == Some(h))
                || state.config.former().any(|was| was.has(h) || h == was.apps) =>
        {
            errors.push(FieldError::new("hostname", "invalid_value"));
            None
        }
        Some(h) => Some(h.to_owned()),
    };
    let service = match req.service_id.as_deref().map(Uuid::parse_str) {
        None => {
            errors.push(FieldError::new("service_id", "required"));
            None
        }
        Some(Err(_)) => {
            errors.push(FieldError::new("service_id", "invalid_format"));
            None
        }
        Some(Ok(id)) => match repo::domains::service_in_environment(&state.db, env.project_id, env.id, id).await? {
            Some((name, kind)) if matches!(kind.as_str(), "web" | "api") => Some((id, name)),
            // Workers and cron services take no requests.
            Some(_) => {
                errors.push(FieldError::new("service_id", "invalid_value"));
                None
            }
            None => {
                errors.push(FieldError::new("service_id", "not_found"));
                None
            }
        },
    };
    let (Some(hostname), Some((service_id, service_name)), true) = (hostname, service, errors.is_empty()) else {
        return Err(AppError::validation(errors));
    };
    let project = repo::projects::get(&state.db, env.project_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    // One writer per environment: the count and the redirect target hold.
    repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    if let Some(target) = req.redirect_to.as_deref() {
        // Another hostname of the same service: one of its domains or its default one.
        let default = hostnames::hostname(&service_name, &env.name, env.kind, &project.project_ref, apps_domain);
        let own = repo::domains::hostnames_of_service(&mut *tx, env.id, service_id).await?;
        if target == hostname || !(target == default || own.iter().any(|h| h == target)) {
            return Err(AppError::field("redirect_to", "invalid_value"));
        }
    }
    // The plan's custom domains (compute.md "Plan limits"), then the instance's cap.
    crate::platform::limits::ensure_custom_domain_room(&mut tx, state, env.workspace_id, env.id).await?;
    if repo::domains::count(&mut *tx, env.id).await? >= MAX_PER_ENVIRONMENT {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            format!("An environment has at most {MAX_PER_ENVIRONMENT} custom domains."),
        ));
    }
    let id = Uuid::now_v7();
    let token = new_opaque_token()?;
    let inserted = repo::domains::insert(
        &mut *tx,
        &NewDomain {
            id,
            workspace_id: env.workspace_id,
            project_id: env.project_id,
            environment_id: env.id,
            service_id,
            hostname: &hostname,
            redirect_to: req.redirect_to.as_deref(),
            verification_token: &token,
        },
    )
    .await;
    match inserted {
        Ok(()) => {}
        // Whoever holds it: the answer does not say where.
        Err(err) if unique_violation(&err).is_some() => return Err(domain_taken()),
        Err(err) => return Err(err.into()),
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "domain.added")
            .resource(Resource::new("domain", id, &hostname))
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "service_id": service_id, "redirect_to": req.redirect_to })),
    )
    .await?;
    tx.commit().await?;
    let row = repo::domains::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(present(state, row, &edge_addresses(state).await?))
}

pub async fn get(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Domain> {
    let (row, access) = domain_access(state, caller, id).await?;
    access.require_in_project(Action::ComputeRead, row.project_id)?;
    Ok(present(state, row, &edge_addresses(state).await?))
}

/// `POST /v1/domains/{id}/verify`: checks now.
pub async fn verify(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Domain> {
    let (row, access) = domain_access(state, caller, id).await?;
    let kind = EnvironmentKind::parse(&row.environment_kind).unwrap_or(EnvironmentKind::Production);
    require_write(&access, kind, row.project_id)?;
    if let Some(checked) = row.checked_at {
        let since = (OffsetDateTime::now_utc() - checked).whole_seconds();
        let ca_failed =
            row.status == "failed" && matches!(row.status_message.as_deref(), Some("acme_failed" | "caa_forbids"));
        if ca_failed && since < REISSUE_EVERY_S {
            return Err(AppError::rate_limited(u64::try_from(REISSUE_EVERY_S - since).unwrap_or(1)));
        }
        if since < VERIFY_EVERY_S {
            return Err(AppError::rate_limited(u64::try_from(VERIFY_EVERY_S - since).unwrap_or(1)));
        }
    }
    let row = check_dns(state, id).await?.ok_or_else(AppError::not_found)?;
    Ok(present(state, row, &edge_addresses(state).await?))
}

pub async fn delete(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let (row, access) = domain_access(state, caller, id).await?;
    let kind = EnvironmentKind::parse(&row.environment_kind).unwrap_or(EnvironmentKind::Production);
    require_write(&access, kind, row.project_id)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::domains::lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    repo::domains::delete(&mut *tx, id).await?;
    // An order under way goes too, with its sealed key.
    repo::acme::delete_order(&mut *tx, &row.hostname).await?;
    let chain = match row.certificate_id {
        Some(certificate_id) => repo::domains::delete_certificate(&mut tx, certificate_id).await?,
        None => None,
    };
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "domain.removed")
            .resource(Resource::new("domain", row.id, &row.hostname))
            .project(row.project_id)
            .meta(json!({ "environment_id": row.environment_id, "service_id": row.service_id })),
    )
    .await?;
    tx.commit().await?;
    routes::changed(state).await;
    if let Some(chain) = chain {
        revoke(state, &chain).await;
    }
    Ok(())
}
