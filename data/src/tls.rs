//! TLS (rustls, ring, TLS 1.3 only) with the instance's service identity: `key.pem`, `cert.pem`
//! and `ca.pem` in `OXARIUM_IDENTITY_DIR`, written by the agent and replaced on renewal.
//!
//! - **DB routers** (`data` listener): the server certificate must chain to the fleet CA for server
//!   use and carry the SAN URI `urn:oxarium:service:db-router:<instance>`. Any router instance is
//!   accepted, and which one answered is read from its certificate: when a router is replaced the
//!   new one answers on the same address, and the pool retires connections through one that left
//!   the snapshot. No SNI, no resumption: every connection verifies the certificate.
//! - **The control plane's `data` listener**: WebPKI against the fleet CA, for the host of
//!   `OXARIUM_CONTROL_PLANE_URL`, although the address dialled is `OXARIUM_DATA_CONTROL_PLANE`.

use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// The SAN URI prefix of a DB router's service certificate.
pub const ROUTER_URI_PREFIX: &str = "urn:oxarium:service:db-router:";

/// The name handed to the router verifier: it never leaves the process (SNI is off).
pub const ROUTER_NAME: &str = "db-router.oxarium.invalid";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError(pub String);

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsError {}

/// The *ring* provider, as the backend and the router use it (static musl builds without cmake;
/// rustls marks it deprecated because it has no post-quantum key exchange).
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The SAN URIs of a certificate.
pub fn san_uris(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return Vec::new() };
    let Ok(Some(san)) = cert.subject_alternative_name() else { return Vec::new() };
    san.value
        .general_names
        .iter()
        .filter_map(|n| match n {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
        .collect()
}

/// The DB router instance a certificate belongs to.
pub fn router_instance(der: &[u8]) -> Option<String> {
    let uris = san_uris(der);
    let [uri] = uris.as_slice() else { return None };
    let id = uri.strip_prefix(ROUTER_URI_PREFIX)?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')).then(|| id.to_owned())
}

/// The identity as read from its files.
pub struct Identity {
    pub ca: CertificateDer<'static>,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self, TlsError> {
        let read = |name: &str| std::fs::read(dir.join(name)).map_err(|e| TlsError(format!("{name}: {e}")));
        let bad = |name: &str| TlsError(format!("{name}: not a PEM certificate or key"));
        let ca = CertificateDer::pem_slice_iter(&read("ca.pem")?)
            .next()
            .and_then(Result::ok)
            .ok_or_else(|| bad("ca.pem"))?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&read("cert.pem")?)
            .collect::<Result<_, _>>()
            .map_err(|_| bad("cert.pem"))?;
        if chain.is_empty() {
            return Err(bad("cert.pem"));
        }
        let key = PrivateKeyDer::from_pem_slice(&read("key.pem")?).map_err(|_| bad("key.pem"))?;
        Ok(Self { ca, chain, key })
    }

    /// The client configuration for the DB routers' `data` listeners.
    pub fn router_client(&self) -> Result<Arc<ClientConfig>, TlsError> {
        let provider = provider();
        let verifier = Arc::new(RouterVerifier { ca: self.ca.clone(), provider: provider.clone() });
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(self.chain.clone(), self.key.clone_key())
            .map_err(|e| TlsError(e.to_string()))?;
        config.enable_sni = false;
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Arc::new(config))
    }

    /// The client configuration for the control plane's `data` listener.
    pub fn control_plane_client(&self) -> Result<Arc<ClientConfig>, TlsError> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).map_err(|e| TlsError(format!("ca.pem: {e}")))?;
        let config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(self.chain.clone(), self.key.clone_key())
            .map_err(|e| TlsError(e.to_string()))?;
        Ok(Arc::new(config))
    }
}

/// A DB router's certificate: the fleet CA for server use, and a router's SAN URI.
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
        _server_name: &ServerName<'_>,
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
        router_instance(end_entity).map(|_| ServerCertVerified::assertion()).ok_or_else(|| bad("not a DB router's"))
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
