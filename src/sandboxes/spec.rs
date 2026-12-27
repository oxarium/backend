//! What a server gets of a sandbox (contract fleet-protocol.md "Sandboxes").

use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};
use sqlx::PgConnection;

use super::numbers::{CONNECTIONS, CONNECTIONS_PER_S, IMAGE_BYTES_MAX, MIB, PIDS, WEIGHT};
use crate::compute::{ROUTER_WORKLOAD, registry};
use crate::crypto::{Aad, Sealed};
use crate::error::{AppError, AppResult};
use crate::fleet::model::DesiredInstance;
use crate::repo;
use crate::repo::sandboxes::Starting;
use crate::state::AppState;

pub const KIND: &str = "sandbox";
/// Vite's development server answers only for names that it knows, and takes one more from here.
const VITE_HOSTS: &str = "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS";

/// Whom no sandbox reaches beside all private addresses, and who reaches them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub closed: Value,
    pub ingress_from: Value,
}

/// As the fleet is now.
pub async fn network(conn: &mut PgConnection) -> Result<Network, sqlx::Error> {
    let of = |addresses: Vec<String>| Value::from_iter(addresses.into_iter().map(|address| format!("{address}/32")));
    Ok(Network {
        closed: of(repo::sandboxes::addresses_of_the_fleet(&mut *conn).await?),
        ingress_from: of(repo::compute::router_overlays(conn, ROUTER_WORKLOAD).await?),
    })
}

/// What somebody wants, with everything decided.
pub struct Wanted<'a> {
    /// With its digest.
    pub image: &'a str,
    pub folder: &'a str,
    pub memory_mb: i32,
    pub cpu_millis: i32,
    pub disk_mb: i32,
    pub lifetime_s: i32,
    pub internet: bool,
    /// Its own variables, which are secret.
    pub env: &'a BTreeMap<String, String>,
}

/// As it is stored, without what is secret.
pub fn build(apps_domain: Option<&str>, network: &Network, wanted: &Wanted<'_>) -> Value {
    // No agent takes the same name twice, and whoever sets one means it.
    let hosts = apps_domain.filter(|_| !wanted.env.contains_key(VITE_HOSTS));
    let env: BTreeMap<&str, String> = hosts.map(|domain| (VITE_HOSTS, format!(".{domain}"))).into_iter().collect();
    json!({
        "image": wanted.image,
        "image_max_bytes": IMAGE_BYTES_MAX,
        "env": env,
        "folder": wanted.folder,
        "resources": {
            "cpu_millis": wanted.cpu_millis,
            "memory_bytes": i64::from(wanted.memory_mb) * MIB,
            "disk_bytes": i64::from(wanted.disk_mb) * MIB,
            "pids": PIDS,
        },
        "weights": { "cpu": WEIGHT, "io": WEIGHT },
        "lifetime_s": wanted.lifetime_s,
        "network": {
            "internet": wanted.internet,
            "closed": network.closed,
            "ingress_from": network.ingress_from,
            "connections": CONNECTIONS,
            "connections_per_s": CONNECTIONS_PER_S,
        },
    })
}

/// Seals the variables of a sandbox until it runs. `None`: it has none.
pub fn seal(state: &AppState, id: uuid::Uuid, env: &BTreeMap<String, String>) -> AppResult<Option<Sealed>> {
    if env.is_empty() {
        return Ok(None);
    }
    let mut plain = serde_json::to_vec(env).map_err(AppError::internal)?;
    let sealed = state.keyring.seal(&plain, Aad::Sandbox { sandbox_id: id });
    plain.fill(0);
    sealed.map(Some)
}

fn open(state: &AppState, of: &Starting) -> AppResult<Value> {
    let (Some(key_id), Some(sealed)) = (&of.secret_key_id, &of.secret_sealed) else { return Ok(json!({})) };
    let mut plain = state.keyring.open(key_id, sealed, Aad::Sandbox { sandbox_id: of.id })?;
    let env = serde_json::from_slice(&plain).map_err(|_| AppError::internal("the variables of a sandbox"));
    plain.fill(0);
    env
}

/// Adds what is secret, to those that have not been said to run: their variables, and the right to load an image of the
/// server's own registry.
pub async fn inject(state: &AppState, instances: &mut [DesiredInstance], starting: Vec<Starting>) -> AppResult<()> {
    let mut starting: HashMap<uuid::Uuid, Starting> = starting.into_iter().map(|of| (of.id, of)).collect();
    for instance in instances.iter_mut().filter(|i| i.kind == KIND) {
        let Some(of) = starting.remove(&instance.id) else { continue };
        let spec = &mut instance.spec;
        match open(state, &of) {
            Ok(env) => spec["secret_env"] = env,
            // Without them it would run as another one. The agent refuses an instance without an image, and says so.
            Err(err) => {
                tracing::error!(sandbox = %of.id, error = ?err, "the variables of a sandbox are unreadable");
                spec["image"] = json!("");
                continue;
            }
        }
        // Only the registry under its name of today gets a token that opens it.
        let image = spec["image"].as_str().unwrap_or_default().to_owned();
        let own = state.config.compute.registry_host.as_deref();
        if own.is_some()
            && registry::split_image(&image).map(|(host, _)| host) == own
            && let Some(pull) = registry::pull_secret(state, &image, &[]).await?
        {
            spec["image_pull"] = pull;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_gets_the_limits_and_no_secret() {
        let network = Network { closed: json!(["203.0.113.5/32"]), ingress_from: json!(["10.90.0.3/32"]) };
        let env = BTreeMap::from([("API_KEY".to_owned(), "k-123".to_owned())]);
        let wanted = Wanted {
            image: "docker.io/library/python@sha256:aa",
            folder: "/work",
            memory_mb: 512,
            cpu_millis: 1000,
            disk_mb: 1024,
            lifetime_s: 900,
            internet: false,
            env: &env,
        };
        let spec = build(Some("apps.example.com"), &network, &wanted);
        assert_eq!(
            spec,
            json!({
                "image": "docker.io/library/python@sha256:aa",
                "image_max_bytes": 2_147_483_648_i64,
                "env": { "__VITE_ADDITIONAL_SERVER_ALLOWED_HOSTS": ".apps.example.com" },
                "folder": "/work",
                "resources": {
                    "cpu_millis": 1000, "memory_bytes": 536_870_912, "disk_bytes": 1_073_741_824, "pids": 512,
                },
                "weights": { "cpu": 10, "io": 10 },
                "lifetime_s": 900,
                "network": {
                    "internet": false, "closed": ["203.0.113.5/32"], "ingress_from": ["10.90.0.3/32"],
                    "connections": 512, "connections_per_s": 100,
                },
            })
        );
        // Whoever sets that name means it.
        let own = BTreeMap::from([(VITE_HOSTS.to_owned(), "example.org".to_owned())]);
        let spec = build(Some("apps.example.com"), &network, &Wanted { env: &own, ..wanted });
        assert_eq!(spec["env"], json!({}));
    }
}
