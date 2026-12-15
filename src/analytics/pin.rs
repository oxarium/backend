//! TLS to `https://` analytics shards (insights.md "Shards"): the shard's
//! certificate is accepted only if its SHA-256 is the one pinned in
//! `analytics_shards.tls_sha256`. No CA, no hostname: shards use
//! self-signed certificates. The pin is taken at registration (given by the
//! operator, or read by a handshake that sends nothing) and again on `repin`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Lowercase hex SHA-256 of a DER certificate.
pub fn fingerprint(cert: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(cert))
}

/// 64 lowercase hex digits.
pub fn is_pin(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug)]
struct Pinned {
    /// `None`: accept any certificate and note it (reading the pin).
    pin: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity);
        let ok = self.pin.as_ref().is_none_or(|pin| *pin == got);
        *self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(got);
        if ok {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("the shard's certificate is not the pinned one (repin if it changed)".into()))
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

fn config(verifier: Arc<Pinned>) -> Result<Arc<ClientConfig>, String> {
    let mut config = ClientConfig::builder_with_provider(verifier.provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.enable_sni = false;
    Ok(Arc::new(config))
}

/// The client config for a shard pinned to `pin`.
pub fn client(pin: &str) -> Result<Arc<ClientConfig>, String> {
    let verifier =
        Pinned { pin: Some(pin.to_owned()), seen: Mutex::new(None), provider: crate::fleet::tls::provider() };
    config(Arc::new(verifier))
}

/// Never sent (no SNI) nor checked (the pin is): rustls wants a name.
const SERVER_NAME: &str = "oxa-analytics.invalid";

pub async fn connect(authority: &str, config: Arc<ClientConfig>) -> Result<TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(SERVER_NAME).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect(authority).await.map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);
    TlsConnector::from(config).connect(name, tcp).await.map_err(|e| format!("TLS: {e}"))
}

/// The shard's certificate fingerprint, read by a handshake that sends no
/// request (so no token).
pub async fn read_pin(authority: &str, timeout: Duration) -> Result<String, String> {
    let verifier = Arc::new(Pinned { pin: None, seen: Mutex::new(None), provider: crate::fleet::tls::provider() });
    let config = config(verifier.clone())?;
    tokio::time::timeout(timeout, connect(authority, config)).await.map_err(|_| "timed out".to_owned())??;
    verifier
        .seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .ok_or_else(|| "no certificate".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_64_lowercase_hex() {
        assert!(is_pin(&"a1".repeat(32)));
        assert!(!is_pin(&"A1".repeat(32)));
        assert!(!is_pin("abc"));
        assert_eq!(fingerprint(b"").len(), 64);
    }
}
