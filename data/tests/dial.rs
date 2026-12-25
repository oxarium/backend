//! A connection through a DB router's `data` listener, against a stand-in that speaks TLS with the
//! fleet's certificates: the router's certificate is required, the instance that answered is read
//! from it, the preamble line is JSON, and only `AuthenticationOk` is accepted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use oxa_data::conn::{ConnError, dial};
use oxa_data::tls::Identity;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

struct Leaf {
    cert_pem: String,
    key_pem: String,
}

fn ca() -> (String, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let pem = params.self_signed(&key).unwrap().pem();
    (pem, Issuer::new(params, key))
}

fn leaf(issuer: &Issuer<'static, KeyPair>, uri: &str, server: bool) -> Leaf {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages =
        vec![if server { ExtendedKeyUsagePurpose::ServerAuth } else { ExtendedKeyUsagePurpose::ClientAuth }];
    params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    let cert = params.signed_by(&key, issuer).unwrap();
    Leaf { cert_pem: cert.pem(), key_pem: key.serialize_pem() }
}

/// A stand-in for the router's `data` listener: client certificates of the fleet CA, the
/// preamble line sent back, then `auth` as the Authentication code.
async fn router(
    ca_pem: &str,
    cert: &Leaf,
    auth: i32,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<String>) {
    let ca = CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).unwrap();
    let provider = oxa_data::tls::provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(tls) = acceptor.accept(tcp).await else { return };
        let mut s = BufReader::new(tls);
        let mut line = String::new();
        s.read_line(&mut line).await.unwrap();
        let len = s.read_i32().await.unwrap();
        let mut startup = vec![0; usize::try_from(len).unwrap() - 4];
        s.read_exact(&mut startup).await.unwrap();
        let _ = tx.send(line);
        let mut out = Vec::new();
        out.extend_from_slice(b"R\0\0\0\x08");
        out.extend_from_slice(&auth.to_be_bytes());
        if auth == 0 {
            out.extend_from_slice(b"K\0\0\0\x0c\0\0\0\x07\0\0\0\x09Z\0\0\0\x05I");
        }
        s.write_all(&out).await.unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest).await;
    });
    (addr, rx)
}

fn identity(ca_pem: &str, issuer: &Issuer<'static, KeyPair>, n: u32) -> Identity {
    let me = leaf(issuer, "urn:oxarium:service:data:0193aaaa-0000-7000-8000-000000000001", false);
    let dir = std::env::temp_dir().join(format!("oxa-data-dial-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
    std::fs::write(dir.join("cert.pem"), &me.cert_pem).unwrap();
    std::fs::write(dir.join("key.pem"), &me.key_pem).unwrap();
    let id = Identity::load(&dir).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    id
}

const ROUTER: &str = "0193bbbb-0000-7000-8000-000000000002";

#[tokio::test]
async fn a_router_is_dialled_and_named_by_its_certificate() {
    let (ca_pem, issuer) = ca();
    let id = identity(&ca_pem, &issuer, 1);
    let cert = leaf(&issuer, &format!("urn:oxarium:service:db-router:{ROUTER}"), true);
    let (addr, line) = router(&ca_pem, &cert, 0).await;
    let tls = id.router_client().unwrap();
    let dialed = dial(tls, addr, "k3x9p2m7q4r8tz", "authenticator", Duration::from_secs(5)).await.unwrap();
    assert_eq!(dialed.router, ROUTER);
    assert_eq!(dialed.conn.cancel_key.as_deref(), Some(&b"\0\0\0\x07\0\0\0\x09"[..]));
    let line = line.await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v, serde_json::json!({"mode": "data", "ref": "k3x9p2m7q4r8tz", "login": "authenticator"}));
    assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
}

#[tokio::test]
async fn another_certificate_or_a_password_request_is_refused() {
    let (ca_pem, issuer) = ca();
    let id = identity(&ca_pem, &issuer, 2);
    // A service certificate of the fleet, but not a router's.
    let other = leaf(&issuer, "urn:oxarium:service:data:0193cccc-0000-7000-8000-000000000003", true);
    let (addr, _) = router(&ca_pem, &other, 0).await;
    let r = dial(id.router_client().unwrap(), addr, "k3x9p2m7q4r8tz", "authenticator", Duration::from_secs(5)).await;
    assert!(matches!(r, Err(ConnError::Tls(_))), "{:?}", r.err());
    // A router's certificate from another CA.
    let (_, foreign) = ca();
    let forged = leaf(&foreign, &format!("urn:oxarium:service:db-router:{ROUTER}"), true);
    let (addr, _) = router(&ca_pem, &forged, 0).await;
    let r = dial(id.router_client().unwrap(), addr, "k3x9p2m7q4r8tz", "authenticator", Duration::from_secs(5)).await;
    assert!(matches!(r, Err(ConnError::Tls(_))), "{:?}", r.err());
    // The right router, but it asks for a password (cleartext: 3).
    let cert = leaf(&issuer, &format!("urn:oxarium:service:db-router:{ROUTER}"), true);
    let (addr, _) = router(&ca_pem, &cert, 3).await;
    let r = dial(id.router_client().unwrap(), addr, "k3x9p2m7q4r8tz", "authenticator", Duration::from_secs(5)).await;
    assert!(matches!(r, Err(ConnError::AuthAsked)), "{:?}", r.err());
}
