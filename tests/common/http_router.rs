//! A simulated HTTP router: what the `http-router` workload does towards
//! the control plane. It holds the service certificate of its instance
//! (identity `http-router`), long-polls the routes snapshot and posts its
//! per-service counters. It proxies nothing: tests read the snapshot the
//! way the real router resolves a request (`Host` -> service -> upstreams).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use serde_json::{Value, json};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use super::agent::{AgentResp, Conn, SimAgent, connector, csr_pem, new_key};

pub struct HttpRouterSim {
    pub addr: SocketAddr,
    pub connector: TlsConnector,
    pub instance_id: Uuid,
    pub cert_pem: String,
}

impl HttpRouterSim {
    /// Asks, as the node running `instance_id`, for the instance's service
    /// certificate and keeps it.
    pub async fn start(node: &SimAgent, instance_id: Uuid) -> Self {
        let key = new_key();
        let r = node
            .call(
                "POST",
                &format!("/agent/v1/instances/{instance_id}/certificate"),
                Some(&json!({ "csr_pem": csr_pem(&key) })),
            )
            .await;
        r.assert(200, "");
        let cert_pem = r.body["certificate_pem"].as_str().unwrap().to_owned();
        Self { addr: node.addr, connector: connector(&node.ca, Some((&cert_pem, &key))), instance_id, cert_pem }
    }

    pub async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> AgentResp {
        let mut conn = Conn::open(self.addr, &self.connector).await.unwrap();
        conn.send(method, path, body).await.unwrap()
    }

    pub async fn routes(&self, since: i64, wait: u64) -> AgentResp {
        self.call("GET", &format!("/agent/v1/http-router/routes?since={since}&wait={wait}"), None).await
    }

    /// The current snapshot.
    pub async fn snapshot(&self) -> Routes {
        let r = self.routes(0, 0).await;
        r.assert(200, "");
        Routes(r.body)
    }

    pub async fn report(&self, services: Value) -> AgentResp {
        self.call(
            "POST",
            "/agent/v1/http-router/report",
            Some(&json!({ "router_version": "0.4.0-sim", "services": services })),
        )
        .await
    }
}

/// A routes snapshot, read like the router reads it.
#[derive(Clone, Debug)]
pub struct Routes(pub Value);

impl Routes {
    pub fn generation(&self) -> i64 {
        self.0["generation"].as_i64().unwrap()
    }

    fn list(&self, key: &str) -> &[Value] {
        self.0[key].as_array().map(Vec::as_slice).unwrap_or_default()
    }

    pub fn host(&self, hostname: &str) -> Option<&Value> {
        self.list("hosts").iter().find(|h| h["hostname"] == hostname)
    }

    pub fn service(&self, id: &Value) -> Option<&Value> {
        self.list("services").iter().find(|s| &s["id"] == id)
    }

    /// The service a public request for `hostname` goes to.
    pub fn service_for(&self, hostname: &str) -> Option<&Value> {
        self.service(&self.host(hostname)?["service_id"])
    }

    /// The service an instance of `environment_id` reaches as `<name>.internal`.
    pub fn internal(&self, environment_id: Uuid, name: &str) -> Option<&Value> {
        let host = format!("{name}.internal");
        self.list("services")
            .iter()
            .find(|s| s["environment_id"] == environment_id.to_string() && s["internal_name"] == host.as_str())
    }

    /// `(instance id, state)` of a service's upstreams, sorted.
    pub fn upstreams(service: &Value) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = service["upstreams"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|u| (u["instance_id"].as_str().unwrap().to_owned(), u["state"].as_str().unwrap().to_owned()))
            .collect();
        out.sort();
        out
    }

    /// Source addresses that may use an environment's internal names.
    pub fn sources(&self, environment_id: Uuid) -> Vec<String> {
        self.list("environments")
            .iter()
            .find(|e| e["id"] == environment_id.to_string())
            .and_then(|e| e["sources"].as_array())
            .map(|list| list.iter().filter_map(|a| a.as_str().map(str::to_owned)).collect())
            .unwrap_or_default()
    }
}
