//! A simulated node agent: real TLS 1.3 (rustls) with the client
//! certificate it gets from `/agent/v1/join`, HTTP/1.1 (hyper client).
//! Shared by the integration tests and `examples/fleet_sim.rs`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use oxarium_backend::fleet::pki::pem_decode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

#[derive(Debug)]
pub struct AgentResp {
    pub status: u16,
    pub body: Value,
    pub text: String,
    pub elapsed: Duration,
    /// `Retry-After` in seconds, if sent.
    pub retry_after: Option<u64>,
}

impl AgentResp {
    pub fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }

    #[track_caller]
    pub fn assert(&self, status: u16, code: &str) {
        assert_eq!(self.status, status, "unexpected status; body: {}", self.text);
        if !code.is_empty() {
            assert_eq!(self.code(), code, "unexpected code; body: {}", self.text);
        }
    }
}

/// Why a request produced no HTTP response.
#[derive(Debug)]
pub enum AgentError {
    Connect(std::io::Error),
    /// TLS handshake refused (e.g. a client certificate from another CA).
    Handshake(std::io::Error),
    Http(hyper::Error),
}

pub fn cert_der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from(pem_decode(pem, "CERTIFICATE").expect("certificate PEM"))
}

pub fn new_key() -> rcgen::KeyPair {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 key")
}

pub fn csr_pem(key: &rcgen::KeyPair) -> String {
    rcgen::CertificateParams::new(Vec::<String>::new())
        .expect("params")
        .serialize_request(key)
        .expect("csr")
        .pem()
        .expect("csr pem")
}

/// A client configuration trusting `ca` and presenting `(cert_pem, key)`.
pub fn connector(ca: &CertificateDer<'static>, client: Option<(&str, &rcgen::KeyPair)>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.clone()).expect("CA root");
    let builder = ClientConfig::builder_with_provider(oxarium_backend::fleet::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots);
    let mut config = match client {
        Some((cert_pem, key)) => builder
            .with_client_auth_cert(
                vec![cert_der(cert_pem)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("client cert"),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

/// One kept-alive HTTP/1.1 connection over TLS.
pub struct Conn {
    sender: SendRequest<Full<Bytes>>,
}

impl Conn {
    pub async fn open(addr: SocketAddr, connector: &TlsConnector) -> Result<Self, AgentError> {
        let tcp = TcpStream::connect(addr).await.map_err(AgentError::Connect)?;
        tcp.set_nodelay(true).ok();
        let name = ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(name, tcp).await.map_err(AgentError::Handshake)?;
        let (sender, connection) = http1::handshake(TokioIo::new(tls)).await.map_err(AgentError::Http)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self { sender })
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub async fn send(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<AgentResp, AgentError> {
        let mut req = hyper::Request::builder().method(method).uri(path).header("host", "localhost");
        let payload = match body {
            Some(value) => {
                req = req.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(value).unwrap())
            }
            None => Bytes::new(),
        };
        self.ask(req.body(Full::new(payload)).unwrap()).await
    }

    async fn ask(&mut self, req: hyper::Request<Full<Bytes>>) -> Result<AgentResp, AgentError> {
        let started = Instant::now();
        self.sender.ready().await.map_err(AgentError::Http)?;
        let response = self.sender.send_request(req).await.map_err(AgentError::Http)?;
        let status = response.status().as_u16();
        let retry_after =
            response.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let bytes = response.into_body().collect().await.map_err(AgentError::Http)?.to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(AgentResp { status, body, text, elapsed: started.elapsed(), retry_after })
    }
}

/// The version of an agent that a test says nothing else of.
const VERSION: &str = "0.3.0-sim";

/// A node: its key, and after joining its id and certificate.
pub struct SimAgent {
    pub addr: SocketAddr,
    pub ca: CertificateDer<'static>,
    pub key: rcgen::KeyPair,
    pub node_id: Option<Uuid>,
    pub cert_pem: Option<String>,
    pub join: Value,
    /// What it says it is, when it joins and in each report.
    pub version: String,
    /// What it says in each report that its server has. Null: nothing, as older ones.
    pub has: Mutex<Value>,
    connector: TlsConnector,
}

impl SimAgent {
    pub fn new(addr: SocketAddr, ca: CertificateDer<'static>) -> Self {
        let connector = connector(&ca, None);
        let (version, has) = (VERSION.to_owned(), Mutex::new(Value::Null));
        Self { addr, ca, key: new_key(), node_id: None, cert_pem: None, join: Value::Null, version, has, connector }
    }

    /// Presents `cert_pem` (signed for this agent's key) from now on.
    pub fn use_certificate(&mut self, cert_pem: String) {
        self.connector = connector(&self.ca, Some((&cert_pem, &self.key)));
        self.cert_pem = Some(cert_pem);
    }

    /// Presents no client certificate from now on.
    pub fn drop_certificate(&mut self) {
        self.connector = connector(&self.ca, None);
    }

    pub async fn conn(&self) -> Result<Conn, AgentError> {
        Conn::open(self.addr, &self.connector).await
    }

    /// The server's end of a terminal: the stream after the upgrade, or what the console answered instead.
    pub async fn stream(&self, operation: &str) -> Result<TlsStream<TcpStream>, AgentResp> {
        let started = Instant::now();
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut tls = self.connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        let request = format!(
            "GET /agent/v1/streams/{operation} HTTP/1.1\r\nHost: localhost\r\n\
             Connection: Upgrade\r\nUpgrade: oxarium-exec\r\n\r\n"
        );
        tls.write_all(request.as_bytes()).await.unwrap();
        // One byte after the other: what follows the answer is the stream's.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(tls.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap().to_lowercase();
        let of = |name: &str| head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": "));
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        if status == 101 {
            assert_eq!((of("connection"), of("upgrade")), (Some("upgrade"), Some("oxarium-exec")), "{head}");
            return Ok(tls);
        }
        let mut body = vec![0; of("content-length").unwrap().parse().unwrap()];
        tls.read_exact(&mut body).await.unwrap();
        let text = String::from_utf8(body).unwrap();
        let body = serde_json::from_str(&text).unwrap();
        Err(AgentResp { status, body, text, elapsed: started.elapsed(), retry_after: None })
    }

    /// One request on a fresh connection.
    pub async fn try_call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<AgentResp, AgentError> {
        self.conn().await?.send(method, path, body).await
    }

    pub async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> AgentResp {
        self.try_call(method, path, body).await.unwrap_or_else(|e| panic!("{method} {path}: {e:?}"))
    }

    /// `PUT`s some bytes.
    pub async fn bring(&self, path: &str, bytes: Vec<u8>) -> AgentResp {
        let req = hyper::Request::builder().method("PUT").uri(path).header("host", "localhost");
        let req = req.body(Full::new(Bytes::from(bytes))).unwrap();
        self.conn().await.unwrap().ask(req).await.unwrap_or_else(|e| panic!("PUT {path}: {e:?}"))
    }

    pub fn join_body(&self, token: &str, hostname: &str) -> Value {
        json!({
            "token": token,
            "csr_pem": csr_pem(&self.key),
            "hostname": hostname,
            "agent_version": self.version,
            "os": "linux",
            "arch": "x86_64",
            "capacity": { "cpu_millis": 4000, "memory_bytes": 8_i64 << 30, "disk_bytes": 100_i64 << 30 },
            "labels": { "region": "test" },
            "advertise_address": "192.0.2.10",
            "wireguard": { "public_key": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", "listen_port": 51820 },
        })
    }

    /// `POST /agent/v1/join` with `body`; on success adopts the certificate.
    pub async fn join_with(&mut self, body: &Value) -> AgentResp {
        let r = self.call("POST", "/agent/v1/join", Some(body)).await;
        if r.status == 201 {
            self.node_id = Some(r.body["node_id"].as_str().unwrap().parse().unwrap());
            self.use_certificate(r.body["certificate_pem"].as_str().unwrap().to_owned());
            self.join = r.body.clone();
        }
        r
    }

    pub async fn join(&mut self, token: &str, hostname: &str) -> AgentResp {
        let body = self.join_body(token, hostname);
        self.join_with(&body).await
    }

    pub async fn desired(&self, since: i64, wait: u64) -> AgentResp {
        self.call("GET", &format!("/agent/v1/desired?since={since}&wait={wait}"), None).await
    }

    pub fn report_body(observed: i64, instances: Value, operations: Value) -> Value {
        json!({
            "observed_generation": observed,
            "agent_version": VERSION,
            "usage": {
                "cpu_millis_used": 250, "memory_bytes_used": 1_i64 << 30, "memory_bytes_available": 7_i64 << 30,
                "disk_bytes_used": 5_i64 << 30, "disk_bytes_available": 95_i64 << 30, "load1": 0.25
            },
            "instances": instances,
            "operations": operations,
            "wireguard": { "public_key": "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=", "peers_up": 0 },
        })
    }

    pub async fn report(&self, observed: i64, instances: Value, operations: Value) -> AgentResp {
        let mut body = Self::report_body(observed, instances, operations);
        body["agent_version"] = json!(self.version);
        body["capacity"] = self.has.lock().unwrap().clone();
        self.call("POST", "/agent/v1/report", Some(&body)).await
    }

    /// Reports every instance of `desired` as running at its generation.
    pub async fn report_running(&self, desired: &Value) -> AgentResp {
        let instances: Vec<Value> = desired["instances"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|i| {
                        json!({
                            "id": i["id"], "generation": i["generation"], "state": "running",
                            "restarts": 0, "healthy": true, "started_at": "2026-01-01T00:00:00Z"
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let generation = desired["generation"].as_i64().unwrap_or(0);
        self.report(generation, Value::Array(instances), json!([])).await
    }
}
