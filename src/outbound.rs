//! HTTP requests the control plane makes to addresses that users or remote
//! servers name (registry token endpoints, GitHub, ACME). One request, one
//! connection, no redirects followed.
//!
//! SSRF: only `https` on the default resolver, and every address the name
//! resolves to must be a public unicast address; the connection goes to the
//! address that was checked (no second lookup). Hosts the operator lists in
//! `OUTBOUND_ALLOW_HOSTS` (`host[:port]`) are exempt and may use `http`
//! (a registry on the operator's own network, tests).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{HOST, HeaderMap, USER_AGENT};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::state::AppState;

const AGENT: &str = "oxarium-control-plane";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    /// Not a URL this client requests (scheme, credentials in it, no host).
    Url(&'static str),
    /// The host resolves to an address the control plane does not call.
    Blocked,
    Timeout,
    TooLarge,
    Io(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(why) => write!(f, "url not accepted: {why}"),
            Self::Blocked => f.write_str("the host resolves to a non-public address"),
            Self::Timeout => f.write_str("timed out"),
            Self::TooLarge => f.write_str("response too large"),
            Self::Io(message) => f.write_str(message),
        }
    }
}

fn io(e: impl std::fmt::Display) -> FetchError {
    FetchError::Io(e.to_string())
}

pub struct Request<'a> {
    pub method: hyper::Method,
    pub url: &'a str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Option<Bytes>,
    pub max_bytes: usize,
    pub timeout: Duration,
    /// Instead of the web PKI: a connector with more roots ([`tls_with_roots`]).
    pub tls: Option<TlsConnector>,
}

impl<'a> Request<'a> {
    pub fn get(url: &'a str) -> Self {
        Self {
            method: hyper::Method::GET,
            url,
            headers: Vec::new(),
            body: None,
            max_bytes: 1 << 20,
            timeout: Duration::from_secs(10),
            tls: None,
        }
    }

    pub fn head(url: &'a str) -> Self {
        Self { method: hyper::Method::HEAD, ..Self::get(url) }
    }

    pub fn post(url: &'a str, content_type: &'static str, body: impl Into<Bytes>) -> Self {
        let mut request = Self::get(url);
        request.method = hyper::Method::POST;
        request.headers.push(("content-type", content_type.to_owned()));
        request.body = Some(body.into());
        request
    }

    #[must_use]
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: hyper::StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// Addresses the control plane never calls on a user's word: loopback,
/// private, link-local (cloud metadata), CGNAT (the overlay), multicast,
/// reserved and documentation ranges; IPv4 inside IPv6 is unwrapped first.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_v4(v4);
            }
            let s = v6.segments();
            // NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 and Teredo carry an IPv4 address.
            if (s[0] == 0x64 && s[1] == 0xff9b) || s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0) {
                return false;
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] & 0xffc0) == 0xfec0 // site-local
                || (s[0] == 0x2001 && s[1] == 0xdb8) // documentation
                || v6 == Ipv6Addr::LOCALHOST
                || s[..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        || o[0] >= 240)
}

fn tls() -> Result<TlsConnector, FetchError> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(TlsConnector::from(config.clone()));
    }
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = ClientConfig::builder_with_provider(crate::fleet::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(io)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(CONFIG.get_or_init(|| Arc::new(config)).clone()))
}

/// Whether the operator exempted `host[:port]` from the address check.
pub fn allowed(allow: &[String], host: &str, port: u16) -> bool {
    let with_port = format!("{host}:{port}");
    allow.iter().any(|a| a.eq_ignore_ascii_case(host) || a.eq_ignore_ascii_case(&with_port))
}

/// The checked target of `url`: (host, port, https, address to connect to).
async fn target(allow: &[String], url: &url::Url) -> Result<(String, u16, bool, SocketAddr), FetchError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FetchError::Url("credentials in the URL"));
    }
    let host = url.host_str().ok_or(FetchError::Url("no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(FetchError::Url("scheme")),
    };
    let port = url.port_or_known_default().ok_or(FetchError::Url("no port"))?;
    if !https && !allowed(allow, &host, port) {
        return Err(FetchError::Url("only https"));
    }
    let (addr, _) = resolve(allow, &host, port).await?;
    Ok((host, port, https, addr))
}

/// The address to connect to for `host:port` and whether the operator
/// exempted it: every address the name resolves to must be public unless
/// exempt.
async fn resolve(allow: &[String], host: &str, port: u16) -> Result<(SocketAddr, bool), FetchError> {
    let exempt = allowed(allow, host, port);
    let addrs: Vec<SocketAddr> = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(io)?
        .collect();
    // All of them: a name with one public and one private address is not
    // given the benefit of the doubt.
    if !exempt && !addrs.iter().all(|a| is_public(a.ip())) {
        return Err(FetchError::Blocked);
    }
    let addr = addrs.into_iter().next().ok_or_else(|| io("the host has no address"))?;
    Ok((addr, exempt))
}

/// A TCP connection to `host:port` that a user named for a protocol other
/// than HTTP (a Postgres database to import from, migration.md), under the
/// address rule of [`fetch`]; the connection goes to the checked address.
/// Returns the stream and whether the operator exempted `host[:port]`
/// (`OUTBOUND_ALLOW_HOSTS`): only then may a caller go without TLS.
pub async fn connect(state: &AppState, host: &str, port: u16) -> Result<(TcpStream, bool), FetchError> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let (addr, exempt) = resolve(&state.config.outbound_allow, host, port).await?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(io)?;
    let _ = tcp.set_nodelay(true);
    Ok((tcp, exempt))
}

/// The address to connect to for `host:port` when every address the name
/// resolves to is public; no operator exemption applies (a workspace's own
/// SMTP server, mailer/smtp.rs).
pub async fn resolve_public(host: &str, port: u16) -> Result<SocketAddr, FetchError> {
    resolve(&[], host.trim_start_matches('[').trim_end_matches(']'), port).await.map(|(addr, _)| addr)
}

/// Whether [`connect`] would reach `host:port` now; `Ok(exempt)`.
pub async fn check_host(state: &AppState, host: &str, port: u16) -> Result<bool, FetchError> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    resolve(&state.config.outbound_allow, host, port).await.map(|(_, exempt)| exempt)
}

/// Whether `host[:port]` is exempted by the operator (no lookup).
pub fn exempt(state: &AppState, host: &str, port: u16) -> bool {
    allowed(&state.config.outbound_allow, host.trim_start_matches('[').trim_end_matches(']'), port)
}

/// A TLS connector trusting the web PKI plus `extra` CA certificates (a
/// provider's own CA that the user supplied).
pub fn tls_with_roots(extra: Vec<CertificateDer<'static>>) -> Result<TlsConnector, FetchError> {
    if extra.is_empty() {
        return tls();
    }
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for cert in extra {
        roots.add(cert).map_err(|_| FetchError::Url("certificate"))?;
    }
    let config = ClientConfig::builder_with_provider(crate::fleet::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(io)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Whether the control plane would call `url` now: scheme, no credentials,
/// and every address the name resolves to is public (or exempt).
pub async fn check(state: &AppState, url: &str) -> Result<(), FetchError> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let url: url::Url = url.parse().map_err(|_| FetchError::Url("not a URL"))?;
    target(&state.config.outbound_allow, &url).await.map(|_| ())
}

/// Sends `request`. Redirects are returned, not followed.
pub async fn fetch(state: &AppState, request: Request<'_>) -> Result<Response, FetchError> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let timeout = request.timeout;
    tokio::time::timeout(timeout, send(&state.config.outbound_allow, request)).await.map_err(|_| FetchError::Timeout)?
}

fn outgoing(
    request: Request<'_>,
    url: &url::Url,
    authority: String,
) -> Result<(hyper::Request<Full<Bytes>>, usize), FetchError> {
    let path = &url[url::Position::BeforePath..];
    let mut builder = hyper::Request::builder()
        .method(request.method)
        .uri(path)
        .header(HOST, authority)
        .header(USER_AGENT, AGENT)
        .header("connection", "close");
    for (name, value) in &request.headers {
        builder = builder.header(*name, value);
    }
    Ok((builder.body(Full::new(request.body.unwrap_or_default())).map_err(io)?, request.max_bytes))
}

async fn send(allow: &[String], request: Request<'_>) -> Result<Response, FetchError> {
    let url: url::Url = request.url.parse().map_err(|_| FetchError::Url("not a URL"))?;
    let (host, port, https, addr) = target(allow, &url).await?;
    let default_port = if https { 443 } else { 80 };
    let authority = if port == default_port { host.clone() } else { format!("{host}:{port}") };
    let connector = request.tls.clone();
    let (outgoing, max_bytes) = outgoing(request, &url, authority)?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(io)?;
    let _ = tcp.set_nodelay(true);
    if https {
        let name = ServerName::try_from(host).map_err(io)?;
        let connector = match connector {
            Some(connector) => connector,
            None => tls()?,
        };
        let stream = connector.connect(name, tcp).await.map_err(io)?;
        exchange(stream, outgoing, max_bytes).await
    } else {
        exchange(tcp, outgoing, max_bytes).await
    }
}

/// Sends a plain-HTTP `request` to `addr`, an address the control plane
/// chose itself (an HTTP router's `internal` listener), with `Host` taken
/// from the URL. No name is resolved; redirects are returned.
pub async fn fetch_at(addr: SocketAddr, request: Request<'_>) -> Result<Response, FetchError> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let timeout = request.timeout;
    let call = async {
        let url: url::Url = request.url.parse().map_err(|_| FetchError::Url("not a URL"))?;
        if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::Url("scheme"));
        }
        let host = url.host_str().ok_or(FetchError::Url("no host"))?.to_owned();
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        let (outgoing, max_bytes) = outgoing(request, &url, authority)?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| FetchError::Timeout)?
            .map_err(io)?;
        let _ = tcp.set_nodelay(true);
        exchange(tcp, outgoing, max_bytes).await
    };
    tokio::time::timeout(timeout, call).await.map_err(|_| FetchError::Timeout)?
}

async fn exchange<S>(stream: S, request: hyper::Request<Full<Bytes>>, max_bytes: usize) -> Result<Response, FetchError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.map_err(io)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(io)?;
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, max_bytes).collect().await.map_err(|_| FetchError::TooLarge)?.to_bytes();
        Ok(Response { status: parts.status, headers: parts.headers, body })
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_unicast_addresses_pass() {
        for ok in ["1.1.1.1", "140.82.112.3", "2606:4700:4700::1111", "172.32.0.1", "100.128.0.1"] {
            assert!(is_public(ok.parse::<IpAddr>().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.2.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert!(!is_public(bad.parse::<IpAddr>().unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))), "{bad}");
        }
    }

    #[tokio::test]
    async fn refuses_before_connecting() {
        async fn check(url: &str) -> Result<(), FetchError> {
            let url: url::Url = url.parse().map_err(|_| FetchError::Url("not a URL"))?;
            target(&[], &url).await.map(|_| ())
        }
        assert_eq!(check("http://example.com/").await, Err(FetchError::Url("only https")));
        assert_eq!(check("ftp://example.com/").await, Err(FetchError::Url("scheme")));
        assert_eq!(check("https://user:pw@example.com/").await, Err(FetchError::Url("credentials in the URL")));
        assert_eq!(check("https://127.0.0.1/").await, Err(FetchError::Blocked));
        assert_eq!(check("https://[::1]:8443/").await, Err(FetchError::Blocked));
        assert_eq!(check("https://169.254.169.254/latest/meta-data").await, Err(FetchError::Blocked));
        assert_eq!(check("https://localhost/").await, Err(FetchError::Blocked));
        // Decimal and short forms are parsed by the URL parser into the same address.
        assert_eq!(check("https://2130706433/").await, Err(FetchError::Blocked));
        assert_eq!(check("https://127.1/").await, Err(FetchError::Blocked));
        let allow = ["127.0.0.1:5000".to_owned()];
        let url: url::Url = "http://127.0.0.1:5000/v2/".parse().unwrap_or_else(|e| panic!("{e}"));
        assert!(target(&allow, &url).await.is_ok());
        let other: url::Url = "http://127.0.0.1:5001/v2/".parse().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(target(&allow, &other).await.map(|_| ()), Err(FetchError::Url("only https")));
    }
}
