//! Client of the DB routers' `control` listener (database.md "The DB
//! router"): TLS 1.3 with the control plane's own client certificate (fleet
//! CA, SAN `urn:oxarium:control-plane`, 24 h, rotated in process), the
//! router's service certificate verified by chain to the fleet CA plus the
//! exact SAN URI `urn:oxarium:service:db-router:<instance_id>` of a router
//! placed on the node we dial (no hostname verification), then a one-line
//! JSON preamble.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::fleet::pki::{self, FleetCa};
use crate::repo;
use crate::repo::databases::RouterEndpoint;
use crate::state::AppState;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ROTATION_CHECK: Duration = Duration::from_secs(600);
/// Pauses before the next try while a router that was just replaced still answers: until its agent
/// has stopped it. About 4 s together.
const HANDOVER_PAUSES_MS: [u64; 12] = [50, 100, 200, 400, 400, 400, 400, 400, 400, 400, 400, 400];
pub const PREAMBLE_MAX: usize = 1024;

/// The name the verifier receives for a node's routers: carries the expected
/// instance ids, one a label. SNI is off, so it never leaves the process.
fn router_server_name(instance_ids: &[Uuid]) -> Option<ServerName<'static>> {
    let ids: Vec<String> = instance_ids.iter().take(ROUTERS_PER_NODE).map(ToString::to_string).collect();
    ServerName::try_from(format!("{}{ROUTER_NAME_SUFFIX}", ids.join("."))).ok()
}

const ROUTER_NAME_SUFFIX: &str = ".db-router.oxarium.invalid";
/// A name holds six ids; a replacement needs two.
const ROUTERS_PER_NODE: usize = 4;

/// Accepts a server certificate only if it chains to the fleet CA (with the
/// serverAuth usage) and its SAN URI is exactly
/// `urn:oxarium:service:db-router:<instance_id>` of a router placed on the
/// node being dialled (database.md "The DB router"). Failing here aborts the
/// handshake before the control plane presents its own certificate.
#[derive(Debug)]
struct RouterVerifier {
    ca: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for RouterVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let bad = |what: &str| rustls::Error::General(format!("router certificate: {what}"));
        let anchor = webpki::anchor_from_trusted_cert(&self.ca).map_err(|e| bad(&e.to_string()))?;
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|e| bad(&e.to_string()))?;
        cert.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &[anchor],
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| bad(&e.to_string()))?;
        let ServerName::DnsName(name) = server_name else { return Err(bad("no expected router instance")) };
        let ids = name.as_ref().strip_suffix(ROUTER_NAME_SUFFIX).unwrap_or_default();
        let mut expected = ids.split('.').filter_map(|id| Uuid::parse_str(id).ok());
        if expected.any(|id| pki::is_service_cert(end_entity, "db-router", id)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub struct ControlClient {
    current: RwLock<(Arc<ClientConfig>, OffsetDateTime)>,
    provider: Arc<CryptoProvider>,
}

fn client_config(ca: &FleetCa, provider: &Arc<CryptoProvider>) -> AppResult<(Arc<ClientConfig>, OffsetDateTime)> {
    let cert =
        ca.issue_control_plane_cert(OffsetDateTime::now_utc()).map_err(|e| AppError::internal(format_args!("{e}")))?;
    let verifier = Arc::new(RouterVerifier { ca: ca.cert_der.clone(), provider: provider.clone() });
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(AppError::internal)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert.chain, cert.key)
        .map_err(AppError::internal)?;
    // The server name only carries the expected instance to the verifier;
    // no resumption, so every connection verifies the certificate.
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(config), cert.not_after))
}

impl ControlClient {
    pub fn new(ca: &FleetCa, provider: Arc<CryptoProvider>) -> AppResult<Self> {
        let current = client_config(ca, &provider)?;
        Ok(Self { current: RwLock::new(current), provider })
    }

    fn config(&self) -> Arc<ClientConfig> {
        match self.current.read() {
            Ok(guard) => guard.0.clone(),
            Err(poisoned) => poisoned.into_inner().0.clone(),
        }
    }

    pub fn not_after(&self) -> OffsetDateTime {
        match self.current.read() {
            Ok(guard) => guard.1,
            Err(poisoned) => poisoned.into_inner().1,
        }
    }

    /// Re-issues the client certificate once 2/3 of its lifetime has passed.
    pub fn rotate_if_due(&self, ca: &FleetCa) -> AppResult<bool> {
        if self.not_after() - OffsetDateTime::now_utc() > pki::SERVICE_CERT_LIFETIME / 3 {
            return Ok(false);
        }
        let next = client_config(ca, &self.provider)?;
        match self.current.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
        tracing::info!("rotated the control-plane client certificate");
        Ok(true)
    }

    /// Opens a `control` connection to one router and sends the preamble.
    pub async fn connect(
        &self,
        router: &RouterEndpoint,
        listener: super::ControlListener,
        preamble: &serde_json::Value,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let invalid = |what: String| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
        let ip: IpAddr = router.advertise_address.parse().map_err(|_| invalid("bad router address".into()))?;
        let addr = listener.addr(ip);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "router connect timed out"))??;
        tcp.set_nodelay(true)?;
        let connector = TlsConnector::from(self.config());
        let name = router_server_name(&router.instance_ids).ok_or_else(|| invalid("bad router instance id".into()))?;
        let mut tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "router handshake timed out"))??;
        let mut line = serde_json::to_vec(preamble).map_err(|e| invalid(e.to_string()))?;
        line.push(b'\n');
        if line.len() > PREAMBLE_MAX {
            return Err(invalid("preamble too long".into()));
        }
        tls.write_all(&line).await?;
        tls.flush().await?;
        Ok(tls)
    }
}

pub fn trusted_preamble(db_ref: &str, role: &str) -> serde_json::Value {
    json!({ "mode": "trusted", "ref": db_ref, "role": role })
}

pub fn relay_preamble(db_ref: &str) -> serde_json::Value {
    json!({ "mode": "relay", "ref": db_ref })
}

/// Signs of a router that is being replaced: one of ours answered that is not placed there any
/// more, or the connection waited to be taken when the old one stopped to listen.
fn is_handover(err: &std::io::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    matches!(err.kind(), ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof)
        || matches!(
            err.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(CertificateError::NotValidForName))
        )
}

/// A connection through a router.
pub struct Routed {
    pub stream: TlsStream<TcpStream>,
    /// The router at the other end.
    pub router: Uuid,
    /// The generation of it that served when it was dialled. While the next one starts beside it,
    /// either may have answered.
    pub generation: i64,
}

impl Routed {
    /// The handshake checked that the certificate names a router of this node.
    fn new(stream: TlsStream<TcpStream>, node: &RouterEndpoint) -> Option<Self> {
        let router = pki::service_instance(stream.get_ref().1.peer_certificates()?.first()?)?;
        Some(Self { router, generation: node.generation(router)?, stream })
    }
}

/// Connects through any router that serves (starting at a random one). A
/// router that was replaced is forgotten a moment before its agent stops it,
/// and may answer until then: a short wait and another try.
pub async fn connect_any(state: &AppState, preamble: &serde_json::Value) -> AppResult<Routed> {
    let listener = super::ControlListener::of(&state.config.databases);
    let mut pauses = HANDOVER_PAUSES_MS.iter();
    loop {
        let routers = repo::databases::serving_routers(&state.db).await?;
        if routers.is_empty() {
            return Err(AppError::database_not_ready("No database router is running."));
        }
        let start =
            usize::from(crate::crypto::random_array::<2>().map(u16::from_le_bytes).unwrap_or(0)) % routers.len();
        let mut handover = false;
        for i in 0..routers.len().min(3) {
            let router = &routers[(start + i) % routers.len()];
            match state.databases.control.connect(router, listener, preamble).await {
                Ok(stream) => {
                    return Routed::new(stream, router).ok_or_else(|| AppError::internal("a router without a name"));
                }
                Err(err) => {
                    handover |= is_handover(&err);
                    tracing::warn!(routers = ?router.instance_ids, error = %err, "router control connection failed");
                }
            }
        }
        match pauses.next() {
            Some(pause) if handover => tokio::time::sleep(Duration::from_millis(*pause)).await,
            _ => return Err(AppError::database_not_ready("No database router is reachable.")),
        }
    }
}

pub async fn run_rotation(state: AppState) {
    let mut ticker = tokio::time::interval(ROTATION_CHECK);
    loop {
        ticker.tick().await;
        if let Err(err) = state.databases.control.rotate_if_due(&state.fleet.ca) {
            tracing::error!(error = %err, "control-plane certificate rotation failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::client::danger::ServerCertVerifier;

    use super::*;
    use crate::fleet::pki::{NewCa, NodeCsr, pem_decode};

    fn csr() -> NodeCsr {
        let Ok(key) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else { panic!("key") };
        let Ok(params) = CertificateParams::new(Vec::<String>::new()) else { panic!("params") };
        let Ok(csr) = params.serialize_request(&key) else { panic!("csr") };
        let Ok(pem) = csr.pem() else { panic!("pem") };
        let Ok(parsed) = NodeCsr::parse(&pem) else { panic!("parse") };
        parsed
    }

    fn der(pem: &str) -> CertificateDer<'static> {
        let Some(der) = pem_decode(pem, "CERTIFICATE") else { panic!("pem") };
        CertificateDer::from(der)
    }

    fn verify(verifier: &RouterVerifier, cert: &CertificateDer<'_>, name: &ServerName<'_>) -> bool {
        verifier.verify_server_cert(cert, &[], name, &[], UnixTime::now()).is_ok()
    }

    #[test]
    fn router_certificates_are_checked_by_chain_and_exact_san_uri() {
        let provider = crate::fleet::tls::provider();
        let Ok(NewCa { ca, .. }) = FleetCa::generate() else { panic!("ca") };
        let Ok(NewCa { ca: foreign, .. }) = FleetCa::generate() else { panic!("ca") };
        let verifier = RouterVerifier { ca: ca.cert_der.clone(), provider };
        let now = OffsetDateTime::now_utc();
        let (router, other) = (Uuid::now_v7(), Uuid::now_v7());
        let Some(name) = router_server_name(&[router]) else { panic!("name") };
        let issue = |ca: &FleetCa, identity: &str, id: Uuid| {
            let Ok(issued) = ca.issue_service_cert(&csr(), identity, id, now) else { panic!("issue") };
            der(&issued.certificate_pem)
        };

        // The dialled router's own certificate.
        assert!(verify(&verifier, &issue(&ca, "db-router", router), &name));
        // Another router (valid chain, wrong instance).
        assert!(!verify(&verifier, &issue(&ca, "db-router", other), &name));
        // While it is replaced, either of the two; still no third one.
        let Some(both) = router_server_name(&[other, router]) else { panic!("name") };
        assert!(verify(&verifier, &issue(&ca, "db-router", router), &both));
        assert!(verify(&verifier, &issue(&ca, "db-router", other), &both));
        assert!(!verify(&verifier, &issue(&ca, "db-router", Uuid::now_v7()), &both));
        // The right instance id under another identity.
        assert!(!verify(&verifier, &issue(&ca, "http-router", router), &name));
        // The right SAN URI from a foreign CA.
        assert!(!verify(&verifier, &issue(&foreign, "db-router", router), &name));
        // A node certificate with the router's id.
        let Ok(node) = ca.issue_node_cert(&csr(), router, now) else { panic!("node") };
        assert!(!verify(&verifier, &der(&node.certificate_pem), &name));
        // Without an expected instance (a plain name or an IP), nothing passes.
        let ip = ServerName::IpAddress(std::net::IpAddr::from([10, 0, 0, 1]).into());
        assert!(!verify(&verifier, &issue(&ca, "db-router", router), &ip));
        let Ok(plain) = ServerName::try_from("router.example") else { panic!("name") };
        assert!(!verify(&verifier, &issue(&ca, "db-router", router), &plain));
    }

    #[test]
    fn client_config_sends_no_sni_and_presents_its_certificate() {
        let provider = crate::fleet::tls::provider();
        let Ok(NewCa { ca, .. }) = FleetCa::generate() else { panic!("ca") };
        let Ok((config, not_after)) = client_config(&ca, &provider) else { panic!("config") };
        assert!(!config.enable_sni);
        assert!(config.client_auth_cert_resolver.has_certs());
        assert!(not_after > OffsetDateTime::now_utc() + time::Duration::hours(23));
    }
}
