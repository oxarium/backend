//! rustls configuration of the agent listener: TLS 1.3 only, ALPN
//! `http/1.1`, ring provider, the server certificate from a hot-swappable
//! resolver, and client certificates verified against the fleet CA (optional
//! at the TLS layer so `join` works without one; the HTTP layer requires it).

use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, SignatureScheme,
};
use time::OffsetDateTime;

use crate::fleet::pki::{self, FleetCa, ServerCert};

/// The *ring* provider (pure Rust + small C/asm core; builds statically for
/// musl). rustls 0.23.48 deprecates it for lacking post-quantum key
/// exchange; see SECURITY.md.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Serves the current server certificate; [`ServerCertResolver::replace`]
/// swaps it without touching open connections.
pub struct ServerCertResolver {
    current: RwLock<(Arc<CertifiedKey>, OffsetDateTime)>,
}

impl std::fmt::Debug for ServerCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCertResolver").field("not_after", &self.not_after()).finish()
    }
}

fn certified(cert: ServerCert, provider: &CryptoProvider) -> Result<(Arc<CertifiedKey>, OffsetDateTime), String> {
    let key = CertifiedKey::from_der(cert.chain, cert.key, provider).map_err(|e| format!("server certificate: {e}"))?;
    Ok((Arc::new(key), cert.not_after))
}

impl ServerCertResolver {
    pub fn new(cert: ServerCert, provider: &CryptoProvider) -> Result<Self, String> {
        Ok(Self { current: RwLock::new(certified(cert, provider)?) })
    }

    pub fn replace(&self, cert: ServerCert, provider: &CryptoProvider) -> Result<(), String> {
        let next = certified(cert, provider)?;
        match self.current.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
        Ok(())
    }

    pub fn not_after(&self) -> OffsetDateTime {
        match self.current.read() {
            Ok(guard) => guard.1,
            Err(poisoned) => poisoned.into_inner().1,
        }
    }
}

impl ResolvesServerCert for ServerCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match self.current.read() {
            Ok(guard) => Some(guard.0.clone()),
            Err(poisoned) => Some(poisoned.into_inner().0.clone()),
        }
    }
}

/// Client certificate verification against the fleet CA. A certificate that
/// chains to the CA but has expired is still accepted at the TLS layer, so
/// the HTTP layer can answer `401 certificate_expired` (the agent then
/// renews) instead of failing the handshake opaquely.
#[derive(Debug)]
pub struct NodeClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl NodeClientVerifier {
    pub fn new(ca: &FleetCa, provider: Arc<CryptoProvider>) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert_der.clone()).map_err(|e| format!("fleet CA as trust anchor: {e}"))?;
        let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .map_err(|e| format!("client verifier: {e}"))?;
        Ok(Self { inner })
    }
}

impl ClientCertVerifier for NodeClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match self.inner.verify_client_cert(end_entity, intermediates, now) {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. },
            )) => {
                // Verify everything else as of one second before expiry.
                let not_after = pki::not_after(end_entity)
                    .ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
                let secs = u64::try_from(not_after.unix_timestamp() - 1)
                    .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::Expired))?;
                let at = UnixTime::since_unix_epoch(StdDuration::from_secs(secs));
                self.inner.verify_client_cert(end_entity, intermediates, at)
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The listener's rustls configuration.
pub fn server_config(
    ca: &FleetCa,
    resolver: Arc<ServerCertResolver>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ServerConfig>, String> {
    let verifier = NodeClientVerifier::new(ca, provider.clone())?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS configuration: {e}"))?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No resumption: every connection runs the full client certificate check,
    // and no per-session state is kept.
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}
