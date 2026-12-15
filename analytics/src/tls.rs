//! TLS on the TCP listener (insights.md "Shards"). The control plane pins
//! the certificate by its SHA-256, so a self-signed one is enough. Unless
//! `OXA_ANALYTICS_TLS_CERT_FILE`/`_KEY_FILE` name files, one is made at the
//! first start in `<data dir>/tls/` and kept: a new one (a rebuilt disk)
//! means the operator pins again.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// The certificate and key files, given or made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Made at the first start when missing (the files were not given).
    pub generate: bool,
}

impl TlsFiles {
    pub fn in_data_dir(data_dir: &Path) -> Self {
        let dir = data_dir.join("tls");
        Self { cert: dir.join("cert.pem"), key: dir.join("key.pem"), generate: true }
    }
}

/// Lowercase hex SHA-256 of a DER certificate: what the control plane pins.
pub fn fingerprint(cert: &[u8]) -> String {
    Sha256::digest(cert).iter().map(|b| format!("{b:02x}")).collect()
}

/// Loads the certificate chain and key, making them first if allowed.
/// Returns the server config and the leaf's fingerprint.
pub fn load(files: &TlsFiles) -> Result<(Arc<ServerConfig>, String), String> {
    if files.generate && !files.cert.exists() {
        generate(files)?;
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&files.cert)
        .and_then(|certs| certs.collect::<Result<_, _>>())
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    let leaf = chain.first().ok_or_else(|| format!("{}: no certificate", files.cert.display()))?;
    let pin = fingerprint(leaf);
    let key = PrivateKeyDer::from_pem_file(&files.key).map_err(|e| format!("{}: {e}", files.key.display()))?;
    let config = ServerConfig::builder_with_provider(crate::remote::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    Ok((Arc::new(config), pin))
}

fn generate(files: &TlsFiles) -> Result<(), String> {
    let made = rcgen::generate_simple_self_signed(vec!["oxa-analytics.invalid".to_owned()])
        .map_err(|e| format!("making a certificate: {e}"))?;
    if let Some(dir) = files.key.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    write_private(&files.key, made.signing_key.serialize_pem().as_bytes())?;
    // The certificate last: its presence means both are there.
    write_private(&files.cert, made.cert.pem().as_bytes())?;
    tracing::info!(cert = %files.cert.display(), "made a TLS certificate (pin it again if this shard was registered)");
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

const HANDSHAKE: Duration = Duration::from_secs(10);

/// A TCP listener whose connections are TLS. Handshakes run in their own
/// tasks, so a slow client never holds up the others.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, std::net::SocketAddr)>,
    local: std::net::SocketAddr,
    accepting: tokio::task::JoinHandle<()>,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, config: Arc<ServerConfig>) -> io::Result<Self> {
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(64);
        let accepting = tokio::spawn(async move {
            loop {
                let (stream, peer) = match tcp.accept().await {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        tracing::warn!(error = %err, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, peer)).await;
                        }
                        Ok(Err(err)) => tracing::debug!(%peer, error = %err, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local, accepting })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(accepted) => accepted,
            // The accepting task is gone only when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_made_certificate_is_kept_and_its_pin_stays() {
        let dir = tempfile::tempdir().unwrap();
        let files = TlsFiles::in_data_dir(dir.path());
        let (_, first) = load(&files).unwrap();
        assert_eq!(first.len(), 64);
        let (_, again) = load(&files).unwrap();
        assert_eq!(first, again, "the same certificate after a restart");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&files.key).unwrap().permissions().mode() & 0o777, 0o600);
        // Given files are never made.
        let given = TlsFiles { cert: dir.path().join("none.pem"), key: dir.path().join("none.key"), generate: false };
        assert!(load(&given).unwrap_err().contains("none.pem"));
    }
}
