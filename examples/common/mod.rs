//! Shared by the simulators (`fleet_sim`, `db_sim`): the public API client
//! (operator session cookie), CA bootstrap by pin, and latency summaries.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::net::TcpStream;

pub fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

// ---------------------------------------------------------------- public API client

pub struct Api {
    pub addr: SocketAddr,
    pub cookie: String,
    pub origin: String,
}

impl Api {
    pub async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        match tokio::time::timeout(Duration::from_secs(30), self.call_inner(method, path, body)).await {
            Ok(result) => result,
            Err(_) => (0, json!({ "error": "timed out after 30 s" })),
        }
    }

    async fn call_inner(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let tcp = TcpStream::connect(self.addr).await.expect("API reachable");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("cookie", format!("sid={}", self.cookie))
            .header("origin", &self.origin);
        let payload = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Bytes::from(serde_json::to_vec(&v).unwrap())
            }
            None => Bytes::new(),
        };
        let resp = sender.send_request(req.body(Full::new(payload)).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

// ---------------------------------------------------------------- CA bootstrap by pin

/// Accepts any chain but records it; the CA is then picked by its pin (what
/// the real agent does on first contact).
#[derive(Debug)]
struct CaptureChain {
    seen: Mutex<Vec<CertificateDer<'static>>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CaptureChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(end_entity.clone().into_owned());
        seen.extend(intermediates.iter().map(|c| c.clone().into_owned()));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub async fn fetch_ca(addr: SocketAddr, pin: &str) -> CertificateDer<'static> {
    let provider = oxarium_backend::fleet::tls::provider();
    let capture = Arc::new(CaptureChain { seen: Mutex::new(Vec::new()), provider: provider.clone() });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.expect("agent listener reachable");
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let _ = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.expect("TLS");
    let seen = capture.seen.lock().unwrap().clone();
    seen.into_iter()
        .find(|c| oxarium_backend::fleet::pki::spki_pin(c).as_deref() == Some(pin))
        .expect("no certificate in the server chain matches the CA pin")
}

pub fn unix_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn pct(samples: &mut [Duration], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort();
    let idx = ((samples.len() as f64 * p).ceil() as usize).clamp(1, samples.len()) - 1;
    samples[idx].as_secs_f64() * 1000.0
}

pub fn summary(samples: &Mutex<Vec<Duration>>) -> Value {
    let mut s = samples.lock().unwrap().clone();
    json!({
        "count": s.len(),
        "p50_ms": (pct(&mut s, 0.50) * 100.0).round() / 100.0,
        "p99_ms": (pct(&mut s, 0.99) * 100.0).round() / 100.0,
        "max_ms": (pct(&mut s, 1.0) * 100.0).round() / 100.0,
    })
}
