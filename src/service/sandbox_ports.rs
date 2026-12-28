//! An address for a port of a sandbox (contract sandboxes.md "An address for a port"): a name of its own below the apps'
//! domain, which opens with a key only.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::{hostnames, routes};
use crate::crypto;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::sandbox_ports::PortRow;
use crate::sandboxes::names;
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
    let (hostname, led_to) = match give(state, id, of.sandbox.node_id, port, as_localhost).await? {
        Some(given) => given,
        None => {
            names::wait(state).await?;
            // Others may have waited too, and taken them all.
            give(state, id, of.sandbox.node_id, port, as_localhost).await?.ok_or_else(names::not_yet)?
        }
    };
    names::go_on(state);
    if led_to {
        // Whoever opens it at once finds it there.
        routes::taken(state).await;
    }
    let (address, key) = (state.config.edge_url(&hostname), state.keyring.sandbox_port_key(id, port));
    Ok(Port { port, url: format!("{address}/?key={key}"), address, key })
}

/// The name of a port: the one that it has, or a new one, unless there is none now. Also whether the routers lead to it.
async fn give(
    state: &AppState,
    id: Uuid,
    node_id: Uuid,
    port: u16,
    as_localhost: bool,
) -> AppResult<Option<(String, bool)>> {
    let mut tx = state.db.begin().await?;
    // Nobody else gives it a port meanwhile, and its server does not say what has become of it.
    repo::fleet::lock_nodes(&mut tx, &[node_id]).await?;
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
            let Some(hostname) = name(state, &mut tx).await? else { return Ok(None) };
            let new = PortRow { hostname, port: i32::from(port), as_localhost };
            repo::sandbox_ports::insert(&mut *tx, id, &new).await?;
            new.hostname
        }
    };
    // The routers hear of the ports of one that does not run yet when it does.
    let led_to = sandbox.state == "running";
    Effects { http_routes_changed: changed && led_to, ..Effects::default() }.commit(state, tx).await?;
    Ok(Some((hostname, led_to)))
}

/// One that nobody has had, and that a certificate is good for. Nothing when there is none now, but may be soon.
async fn name(state: &AppState, conn: &mut PgConnection) -> AppResult<Option<String>> {
    let compute = &state.config.compute;
    if compute.acme_hosts {
        // The operator's certificate is one that no browser knows.
        return names::take(state, conn).await;
    }
    let domain = compute.apps_domain.as_deref().unwrap_or_default();
    if !repo::sandbox_ports::all_covered(conn, domain).await? {
        return Err(names::no_certificate());
    }
    Ok(Some(hostnames::hostname(&crypto::new_sandbox_label()?, domain)))
}
