//! An address for a port of a sandbox (contract sandboxes.md "An address for a port"): a name of its own below the apps'
//! domain, which opens with a key only.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::{hostnames, routes};
use crate::crypto;
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::repo;
use crate::repo::sandbox_ports::PortRow;
use crate::sandboxes::numbers::ADDRESSED_PORTS;
use crate::service::commands::whole;
use crate::service::sandboxes::{Who, ended, enter};
use crate::state::AppState;
use crate::validation::Validator;

const PORTS: RangeInclusive<i64> = 1..=65_535;

#[derive(Debug, Default, Deserialize)]
pub struct OpenRequest {
    pub port: Option<i64>,
    pub as_localhost: Option<bool>,
}

/// Not `Debug`: whoever has the key is let in.
#[derive(Serialize)]
pub struct Port {
    pub port: u16,
    /// For a person: with the key in it.
    pub url: String,
    pub address: String,
    pub key: String,
}

/// `POST /v1/sandboxes/{sandbox_id}/ports`: it may be asked for before the sandbox runs or something listens there, and
/// the same port has the same one again. The last call says how what listens there is asked.
pub async fn open(state: &AppState, who: &Who, id: Uuid, request: OpenRequest) -> AppResult<Port> {
    let of = enter(state, who, id).await?;
    let mut v = Validator::new();
    if request.port.is_none() {
        v.error("port", "required");
    }
    let port = whole(&mut v, "port", request.port, PORTS, 1);
    v.finish()?;
    let port = u16::try_from(port).map_err(AppError::internal)?;
    of.entered(state, who.audit().as_ref()).await?;

    let as_localhost = request.as_localhost.unwrap_or(false);
    let mut tx = state.db.begin().await?;
    // Nobody else gives it a port meanwhile, and its server does not say what has become of it.
    repo::fleet::lock_nodes(&mut tx, &[of.sandbox.node_id]).await?;
    let sandbox = repo::sandboxes::get(&mut *tx, id).await?.ok_or_else(AppError::not_found)?;
    if sandbox.state == "ended" {
        return Err(ended(&sandbox));
    }
    let known = repo::sandbox_ports::of(&mut *tx, id).await?;
    let mut changed = true;
    let hostname = match known.iter().find(|known| known.port == i32::from(port)) {
        Some(known) => {
            changed = known.as_localhost != as_localhost;
            if changed {
                repo::sandbox_ports::ask_as(&mut *tx, &known.hostname, as_localhost).await?;
            }
            known.hostname.clone()
        }
        None if known.len() >= ADDRESSED_PORTS => return Err(AppError::field("port", "too_many")),
        None => {
            let hostname = name(state, &mut tx).await?;
            let new = PortRow { hostname, port: i32::from(port), as_localhost };
            repo::sandbox_ports::insert(&mut *tx, id, &new).await?;
            new.hostname
        }
    };
    // The routers hear of the ports of one that does not run yet when it does.
    let http_routes_changed = changed && sandbox.state == "running";
    Effects { http_routes_changed, ..Effects::default() }.commit(state, tx).await?;
    if sandbox.state == "running" {
        // Whoever opens it at once finds it there.
        routes::taken(state).await;
    }
    let (address, key) = (state.config.edge_url(&hostname), state.keyring.sandbox_port_key(id, port));
    Ok(Port { port, url: format!("{address}/?key={key}"), address, key })
}

/// One that nobody has had, and that a certificate is good for.
async fn name(state: &AppState, conn: &mut PgConnection) -> AppResult<String> {
    let compute = &state.config.compute;
    let domain = compute.apps_domain.as_deref().unwrap_or_default();
    // Where each name gets a certificate of its own, the operator's is one that no browser knows.
    if compute.acme_hosts || !repo::sandbox_ports::all_covered(conn, domain).await? {
        return Err(AppError::conflict(
            ErrorCode::NoAddress,
            "Each port of a sandbox has a name of its own, and this server has no certificate that is good for all \
             names below the domain of its apps.",
        ));
    }
    Ok(hostnames::hostname(&crypto::new_sandbox_label()?, domain))
}
