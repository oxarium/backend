//! Fleet PKI: the fleet CA (ECDSA P-256, 10 years), node client
//! certificates issued from CSRs (`CN=<node_id>`, SAN URI
//! `urn:oxarium:node:<node_id>`, 24 h), and the agent listener's server
//! certificate. The CA pin is SHA-256 over the CA certificate's DER-encoded
//! SubjectPublicKeyInfo (`sha256:<hex>`).

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber, SubjectPublicKeyInfo,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509CertificationRequest};

use crate::config::AgentHost;
use crate::crypto::{random_array, sha256};

/// Lifetime of node certificates.
pub const NODE_CERT_LIFETIME: Duration = Duration::hours(24);
/// Agents renew after 2/3 of the lifetime.
pub const NODE_CERT_RENEW_AFTER: Duration = Duration::hours(16);
/// Backdating against clock skew between control plane and nodes.
const BACKDATE: Duration = Duration::minutes(5);
/// The agent listener's server certificate; rotated after 2/3.
pub const SERVER_CERT_LIFETIME: Duration = Duration::days(30);
const CA_LIFETIME: Duration = Duration::days(3650);
/// Largest CSR (PEM) accepted.
pub const CSR_PEM_MAX: usize = 8 * 1024;

const CA_COMMON_NAME: &str = "Oxarium fleet CA";
const NODE_URI_PREFIX: &str = "urn:oxarium:node:";

#[derive(Debug)]
pub struct PkiError(pub String);

impl std::fmt::Display for PkiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PkiError {}

impl From<rcgen::Error> for PkiError {
    fn from(err: rcgen::Error) -> Self {
        Self(format!("certificate generation: {err}"))
    }
}

fn serial() -> Result<SerialNumber, PkiError> {
    let mut bytes = random_array::<16>().map_err(|e| PkiError(e.to_string()))?;
    // Positive, non-zero, 127 bits of randomness.
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

fn common_name(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

/// `sha256:<hex>` over the DER SubjectPublicKeyInfo of a certificate.
pub fn spki_pin(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    Some(format!("sha256:{}", data_encoding::HEXLOWER.encode(&sha256(cert.public_key().raw))))
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = data_encoding::BASE64.encode(der);
    let mut out = String::with_capacity(body.len() + body.len() / 64 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub fn pem_decode(pem: &str, label: &str) -> Option<Vec<u8>> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    (parsed.label == label).then_some(parsed.contents)
}

/// The fleet CA, loaded in memory (the key only ever leaves sealed).
pub struct FleetCa {
    pub id: Uuid,
    pub cert_pem: String,
    pub cert_der: CertificateDer<'static>,
    pub pin: String,
    pub not_after: OffsetDateTime,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for FleetCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetCa").field("id", &self.id).field("pin", &self.pin).finish_non_exhaustive()
    }
}

/// A freshly generated CA: the PKCS#8 key must be sealed before storage.
pub struct NewCa {
    pub ca: FleetCa,
    pub key_pkcs8: Vec<u8>,
}

impl FleetCa {
    pub fn generate() -> Result<NewCa, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = common_name(CA_COMMON_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.not_before = now - BACKDATE;
        params.not_after = now + CA_LIFETIME;
        params.serial_number = Some(serial()?);
        let cert = params.self_signed(&key)?;
        let key_pkcs8 = key.serialize_der();
        let ca = Self::from_parts(Uuid::now_v7(), &cert.pem(), &key_pkcs8)?;
        Ok(NewCa { ca, key_pkcs8 })
    }

    /// Rebuilds the CA from its stored certificate and (opened) key.
    pub fn from_parts(id: Uuid, cert_pem: &str, key_pkcs8: &[u8]) -> Result<Self, PkiError> {
        let der =
            pem_decode(cert_pem, "CERTIFICATE").ok_or_else(|| PkiError("fleet CA certificate is not PEM".into()))?;
        let key = KeyPair::try_from(key_pkcs8)?;
        let (_, parsed) =
            X509Certificate::from_der(&der).map_err(|e| PkiError(format!("fleet CA certificate: {e}")))?;
        if parsed.public_key().raw != key.subject_public_key_info().as_slice() {
            return Err(PkiError("fleet CA key does not match its certificate".into()));
        }
        let not_after = parsed.validity().not_after.to_datetime();
        let pin = spki_pin(&der).ok_or_else(|| PkiError("fleet CA certificate is unreadable".into()))?;
        let cert_der = CertificateDer::from(der);
        let issuer = Issuer::from_ca_cert_der(&cert_der, key)?;
        Ok(Self { id, cert_pem: cert_pem.to_owned(), cert_der, pin, not_after, issuer })
    }

    /// Issues a node client certificate for the CSR's public key. The CSR
    /// subject and extensions are ignored.
    pub fn issue_node_cert(&self, csr: &NodeCsr, node_id: Uuid, now: OffsetDateTime) -> Result<IssuedCert, PkiError> {
        let mut params = CertificateParams::default();
        params.distinguished_name = common_name(&node_id.to_string());
        let uri = Ia5String::try_from(format!("{NODE_URI_PREFIX}{node_id}"))?;
        params.subject_alt_names = vec![SanType::URI(uri)];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = now - BACKDATE;
        params.not_after = now + NODE_CERT_LIFETIME;
        params.serial_number = Some(serial()?);
        let cert = params.signed_by(&csr.spki, &self.issuer)?;
        Ok(IssuedCert { certificate_pem: cert.pem(), renew_after: now + NODE_CERT_RENEW_AFTER })
    }

    /// A server certificate for the agent listener (new key each time) plus
    /// the chain to send: `[server, CA]` (agents look for the pinned CA in it).
    pub fn issue_server_cert(&self, hosts: &[AgentHost], now: OffsetDateTime) -> Result<ServerCert, PkiError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let cn = hosts.first().map(ToString::to_string).unwrap_or_else(|| "oxarium-agent-listener".into());
        params.distinguished_name = common_name(&cn);
        params.subject_alt_names = hosts
            .iter()
            .map(|host| match host {
                AgentHost::Dns(name) => Ia5String::try_from(name.as_str()).map(SanType::DnsName),
                AgentHost::Ip(ip) => Ok(SanType::IpAddress(*ip)),
            })
            .collect::<Result<_, _>>()?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = now - BACKDATE;
        params.not_after = now + SERVER_CERT_LIFETIME;
        params.serial_number = Some(serial()?);
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok(ServerCert {
            chain: vec![cert.der().clone(), self.cert_der.clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            not_after: params.not_after,
        })
    }
}

pub struct IssuedCert {
    pub certificate_pem: String,
    pub renew_after: OffsetDateTime,
}

pub struct ServerCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub not_after: OffsetDateTime,
}

/// A validated CSR: PEM `CERTIFICATE REQUEST`, self-signature valid, P-256 key.
pub struct NodeCsr {
    spki: SubjectPublicKeyInfo,
}

impl NodeCsr {
    /// Parses and verifies a CSR. The error is a validation code.
    pub fn parse(pem: &str) -> Result<Self, &'static str> {
        if pem.len() > CSR_PEM_MAX {
            return Err("too_long");
        }
        let der = pem_decode(pem, "CERTIFICATE REQUEST").ok_or("invalid_format")?;
        let (rest, csr) = X509CertificationRequest::from_der(&der).map_err(|_| "invalid_format")?;
        if !rest.is_empty() {
            return Err("invalid_format");
        }
        csr.verify_signature().map_err(|_| "invalid_signature")?;
        let spki = SubjectPublicKeyInfo::from_der(csr.certification_request_info.subject_pki.raw)
            .map_err(|_| "unsupported_key")?;
        if spki.algorithm() != &PKCS_ECDSA_P256_SHA256 {
            return Err("unsupported_key");
        }
        Ok(Self { spki })
    }
}

/// The identity in a (CA-verified) node client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    pub node_id: Uuid,
    pub not_after: OffsetDateTime,
}

/// Reads `CN=<uuid>` + SAN URI `urn:oxarium:node:<same uuid>`; anything else is
/// not a node certificate.
pub fn node_identity(cert_der: &[u8]) -> Option<NodeIdentity> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let mut cns = cert.subject().iter_common_name();
    let cn = cns.next()?.as_str().ok()?;
    if cns.next().is_some() {
        return None;
    }
    let node_id = Uuid::parse_str(cn).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    let uris: Vec<&str> = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        })
        .collect();
    let expected = format!("{NODE_URI_PREFIX}{node_id}");
    if uris.len() != 1 || uris[0] != expected {
        return None;
    }
    Some(NodeIdentity { node_id, not_after: cert.validity().not_after.to_datetime() })
}

/// `not_after` of any certificate (for the verifier's expiry handling).
pub fn not_after(cert_der: &[u8]) -> Option<OffsetDateTime> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    Some(cert.validity().not_after.to_datetime())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csr_for(key: &KeyPair) -> String {
        let params = CertificateParams::new(vec!["ignored.example".to_owned()]).ok();
        let Some(params) = params else { panic!("params") };
        match params.serialize_request(key) {
            Ok(csr) => csr.pem().unwrap_or_default(),
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn ca_round_trip_and_node_cert() {
        let Ok(NewCa { ca, key_pkcs8 }) = FleetCa::generate() else { panic!("generate") };
        assert!(ca.pin.starts_with("sha256:") && ca.pin.len() == 7 + 64);
        let Ok(again) = FleetCa::from_parts(ca.id, &ca.cert_pem, &key_pkcs8) else { panic!("reload") };
        assert_eq!(again.pin, ca.pin);

        let Ok(node_key) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else { panic!("key") };
        let Ok(csr) = NodeCsr::parse(&csr_for(&node_key)) else { panic!("csr") };
        let node_id = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let Ok(issued) = again.issue_node_cert(&csr, node_id, now) else { panic!("issue") };
        let Some(der) = pem_decode(&issued.certificate_pem, "CERTIFICATE") else { panic!("pem") };
        let Some(identity) = node_identity(&der) else { panic!("identity") };
        assert_eq!(identity.node_id, node_id);
        assert!((identity.not_after - (now + NODE_CERT_LIFETIME)).abs() < Duration::seconds(2));
        // The certificate carries the CSR's key.
        let Ok((_, parsed)) = X509Certificate::from_der(&der) else { panic!("parse") };
        assert_eq!(parsed.public_key().raw, node_key.subject_public_key_info().as_slice());
    }

    #[test]
    fn rejects_bad_csrs() {
        assert_eq!(NodeCsr::parse("nope").err(), Some("invalid_format"));
        let Ok(p384) = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384) else { panic!("key") };
        assert_eq!(NodeCsr::parse(&csr_for(&p384)).err(), Some("unsupported_key"));
        let Ok(key) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else { panic!("key") };
        let pem = csr_for(&key);
        let Some(mut der) = pem_decode(&pem, "CERTIFICATE REQUEST") else { panic!("pem") };
        let last = der.len() - 1;
        der[last] ^= 0x01;
        let tampered = pem_encode("CERTIFICATE REQUEST", &der);
        assert!(NodeCsr::parse(&tampered).is_err());
        assert_eq!(NodeCsr::parse(&"x".repeat(CSR_PEM_MAX + 1)).err(), Some("too_long"));
    }
}
