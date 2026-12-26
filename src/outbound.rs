//! HTTP requests the control plane makes to addresses that users or remote
//! servers name (registry token endpoints, GitHub, ACME). One request, one
//! connection, no redirects followed.
//!
//! SSRF: only `https` on the default resolver, and every address the name
//! resolves to must be a public unicast address; the connection goes to one
//! of the addresses that were checked (no second lookup), the first that
//! takes it ([`dial`]). Hosts the operator lists in
//! `OUTBOUND_ALLOW_HOSTS` (`host[:port]`) are exempt and may use `http`
//! (a registry on the operator's own network, tests).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{HOST, HeaderMap, USER_AGENT};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::http::weight;
use crate::state::AppState;

const AGENT: &str = "oxarium-control-plane";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an address may be silent before the next one is tried beside it (RFC 8305).
const NEXT_ADDRESS: Duration = Duration::from_millis(250);

/// The head of an answer, and what is read of one at a time.
const HEAD_MAX: usize = 16 * 1024;
/// An answer is not counted up to this.
const UNCOUNTED_MAX: usize = 16 * 1024;
/// Longer ones share this many KiB. Each has as much of it as it says it has, or else as much as it may become, until it
/// is dropped, and waits for that within its request's time: users name the servers, and those say how slowly it comes.
const ROOM_KIB: usize = 8 * 1024;
static ROOM: Semaphore = Semaphore::const_new(ROOM_KIB);
/// So many times the memory that an answer may have as text it may take as JSON: a short one takes a hundred times.
const PARSED_MAX: usize = 8;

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
    /// How long the answer may be; at 0 only its head is read, however long it is.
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
    /// As many bytes as `body` might have had.
    max_bytes: usize,
    /// What `body` has of [`ROOM`].
    _room: Option<SemaphorePermit<'static>>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The body as JSON; `None` where it is not, or has far more values than an answer of its kind.
    pub fn json(&self) -> Option<serde_json::Value> {
        if weight::parsed(&self.body, |takes| takes.all > PARSED_MAX * self.max_bytes).is_some() {
            return None;
        }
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

/// Whether nobody outside the operator's own network can read what goes to `url` on its way: it is
/// encrypted, or every address of its host is a private one. A name that nothing answers passes;
/// the request itself will say so.
pub async fn stays_private(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else { return false };
    if url.scheme() == "https" {
        return true;
    }
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else { return false };
    match tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await {
        Ok(mut addresses) => addresses.all(|a| !is_public(a.ip())),
        Err(_) => true,
    }
}

/// Whether `url` is no address to send a person's browser to: it is not encrypted, or every address
/// of its host is a private one. A name that has no address now is left as it is.
pub async fn only_inside(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else { return false };
    if url.scheme() != "https" {
        return true;
    }
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else { return false };
    let found = tokio::net::lookup_host((host.trim_matches(['[', ']']), port));
    match tokio::time::timeout(CONNECT_TIMEOUT, found).await {
        Ok(Ok(addresses)) => {
            let addresses: Vec<SocketAddr> = addresses.collect();
            !addresses.is_empty() && addresses.iter().all(|a| !is_public(a.ip()))
        }
        _ => false,
    }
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

/// Whether [`fetch`] asks `url`, as far as its text says: only https, or a host that the operator exempted.
pub fn accepts(allow: &[String], url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else { return false };
    match (url.scheme(), url.host_str(), url.port_or_known_default()) {
        ("https", Some(_), _) => true,
        ("http", Some(host), Some(port)) => allowed(allow, host, port),
        _ => false,
    }
}

/// The checked target of `url`: (host, port, https, addresses to connect to).
async fn target(allow: &[String], url: &url::Url) -> Result<(String, u16, bool, Vec<SocketAddr>), FetchError> {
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
    let (addrs, _) = resolve(allow, &host, port).await?;
    Ok((host, port, https, addrs))
}

/// The addresses of `host:port` and whether the operator exempted it: every
/// address the name resolves to must be public unless exempt.
async fn resolve(allow: &[String], host: &str, port: u16) -> Result<(Vec<SocketAddr>, bool), FetchError> {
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
    if addrs.is_empty() {
        return Err(io("the host has no address"));
    }
    Ok((addrs, exempt))
}

/// `addrs` as the resolver ordered them, but the two families in turns: where
/// one of them leads nowhere, the second try is already the other.
fn in_turns(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let six = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (first, second): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6() == six);
    let (mut first, mut second) = (first.into_iter(), second.into_iter());
    let mut turns = Vec::with_capacity(first.len() + second.len());
    while first.len() + second.len() > 0 {
        turns.extend(first.next());
        turns.extend(second.next());
    }
    turns
}

/// A TCP connection to the first of `addrs` that takes one. An address that
/// refuses makes way for the next at once, a silent one after 250 ms: on a
/// server whose IPv6 leads nowhere every other server is still reached.
pub async fn dial(addrs: Vec<SocketAddr>) -> std::io::Result<TcpStream> {
    let mut left = in_turns(addrs).into_iter();
    let mut tries = FuturesUnordered::new();
    let mut failed = None;
    loop {
        if let Some(addr) = left.next() {
            tries.push(TcpStream::connect(addr));
        }
        tokio::select! {
            tried = tries.next() => match tried {
                Some(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(tcp);
                }
                Some(Err(e)) => {
                    failed.get_or_insert(e);
                }
                None => return Err(failed.unwrap_or_else(|| std::io::Error::other("the host has no address"))),
            },
            () = tokio::time::sleep(NEXT_ADDRESS), if left.len() > 0 => {}
        }
    }
}

/// [`dial`] for a host of the operator's own settings (their bucket, their
/// mail server): any address will do.
pub async fn dial_host(host: &str, port: u16) -> std::io::Result<TcpStream> {
    dial(tokio::net::lookup_host((host.trim_start_matches('[').trim_end_matches(']'), port)).await?.collect()).await
}

/// [`dial`] with this module's limit.
async fn reach(addrs: Vec<SocketAddr>) -> Result<TcpStream, FetchError> {
    tokio::time::timeout(CONNECT_TIMEOUT, dial(addrs)).await.map_err(|_| FetchError::Timeout)?.map_err(io)
}

/// A TCP connection to `host:port` that a user named for a protocol other
/// than HTTP (a Postgres database to import from, migration.md), under the
/// address rule of [`fetch`]; the connection goes to a checked address.
/// Returns the stream and whether the operator exempted `host[:port]`
/// (`OUTBOUND_ALLOW_HOSTS`): only then may a caller go without TLS.
pub async fn connect(state: &AppState, host: &str, port: u16) -> Result<(TcpStream, bool), FetchError> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let (addrs, exempt) = resolve(&state.config.outbound_allow, host, port).await?;
    Ok((reach(addrs).await?, exempt))
}

/// The addresses to [`dial`] for `host:port` when every address the name
/// resolves to is public; no operator exemption applies (a workspace's own
/// SMTP server, mailer/smtp.rs).
pub async fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, FetchError> {
    resolve(&[], host.trim_start_matches('[').trim_end_matches(']'), port).await.map(|(addrs, _)| addrs)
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
    let (host, port, https, addrs) = target(allow, &url).await?;
    let default_port = if https { 443 } else { 80 };
    let authority = if port == default_port { host.clone() } else { format!("{host}:{port}") };
    let connector = request.tls.clone();
    let (outgoing, max_bytes) = outgoing(request, &url, authority)?;
    let tcp = reach(addrs).await?;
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
        exchange(reach(vec![addr]).await?, outgoing, max_bytes).await
    };
    tokio::time::timeout(timeout, call).await.map_err(|_| FetchError::Timeout)?
}

async fn exchange<S>(stream: S, request: hyper::Request<Full<Bytes>>, max_bytes: usize) -> Result<Response, FetchError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(HEAD_MAX)
        .handshake(hyper_util::rt::TokioIo::new(stream))
        .await
        .map_err(io)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(io)?;
        let (parts, body) = response.into_parts();
        let (body, room) = if max_bytes == 0 { (Bytes::new(), None) } else { whole(body, max_bytes).await? };
        Ok(Response { status: parts.status, headers: parts.headers, body, max_bytes, _room: room })
    }
    .await;
    driver.abort();
    result
}

/// An answer's body, `max` bytes at most, and its part of [`ROOM`] when it is a longer one.
async fn whole(body: Incoming, max: usize) -> Result<(Bytes, Option<SemaphorePermit<'static>>), FetchError> {
    let most = body.size_hint().upper().and_then(|bytes| usize::try_from(bytes).ok()).map_or(max, |said| said.min(max));
    let mut body = Limited::new(body, max);
    let (mut whole, mut room) = (Vec::new(), None);
    while let Some(frame) = body.frame().await {
        let Ok(piece) = frame.map_err(|_| FetchError::TooLarge)?.into_data() else { continue };
        if room.is_none() && whole.len() + piece.len() > UNCOUNTED_MAX {
            let kib = u32::try_from(most.div_ceil(1024).min(ROOM_KIB)).map_err(io)?;
            room = Some(ROOM.acquire_many(kib).await.map_err(io)?);
        }
        whole.extend_from_slice(&piece);
    }
    Ok((Bytes::from(whole), room))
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

    #[test]
    fn the_families_take_turns() {
        let parse = |all: &[&str]| -> Vec<SocketAddr> { all.iter().filter_map(|a| a.parse().ok()).collect() };
        let (a, b, c, d) = ("[2606:4700::1]:443", "[2606:4700::2]:443", "1.1.1.1:443", "1.0.0.1:443");
        assert_eq!(in_turns(parse(&[a, b, c, d])), parse(&[a, c, b, d]));
        assert_eq!(in_turns(parse(&[c, a, b])), parse(&[c, a, b]));
        assert_eq!(in_turns(parse(&[c, d, a])), parse(&[c, a, d]));
        assert_eq!(in_turns(parse(&[c, d])), parse(&[c, d]));
        assert!(in_turns(Vec::new()).is_empty());
    }

    /// A name's first address may refuse or say nothing at all (a server whose IPv6 leads nowhere).
    #[tokio::test]
    async fn the_next_address_is_tried_when_one_refuses_or_is_silent() -> std::io::Result<()> {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let good = tokio::net::TcpListener::bind(local).await?;
        let refusing = tokio::net::TcpListener::bind(local).await?.local_addr()?;
        assert_eq!(dial(vec![refusing, good.local_addr()?]).await?.peer_addr()?, good.local_addr()?);

        // A listener whose queue is full answers no more: the kernel drops what comes.
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(local)?;
        let full = socket.listen(0)?;
        let mut queued = Vec::new();
        while let Ok(held) =
            tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(full.local_addr()?)).await
        {
            queued.push(held?);
            assert!(queued.len() < 16, "the queue does not fill");
        }
        let since = std::time::Instant::now();
        let addrs = vec![full.local_addr()?, good.local_addr()?];
        assert_eq!(dial(addrs).await?.peer_addr()?, good.local_addr()?);
        assert!(since.elapsed() >= NEXT_ADDRESS, "the first address had its time");

        // Nobody takes it: the first reason is told.
        let refused = dial(vec![refusing, refusing]).await.map(|_| ()).map_err(|e| e.kind());
        assert_eq!(refused, Err(std::io::ErrorKind::ConnectionRefused));
        assert!(dial(Vec::new()).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn plain_http_stays_private_only_at_private_addresses() {
        for url in ["https://s3.example.com", "http://10.0.0.5:9000", "http://100.99.1.2", "http://[fd00::5]:3900"] {
            assert!(stays_private(url).await, "{url}");
        }
        for url in ["http://1.1.1.1:9000", "http://[2606:4700::1111]:9000", "no address"] {
            assert!(!stays_private(url).await, "{url}");
        }
    }

    #[tokio::test]
    async fn people_are_not_sent_inside() {
        for url in ["http://1.1.1.1:9000", "http://10.0.0.5:3900", "https://10.0.0.5:9000", "https://[fd00::5]"] {
            assert!(only_inside(url).await, "{url}");
        }
        for url in ["https://1.1.1.1", "https://[2606:4700::1111]:9000", "https://no-such-name.invalid", "no address"] {
            assert!(!only_inside(url).await, "{url}");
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

    /// What a server answers with these bytes, which leaves the connection open.
    async fn asked(answer: Vec<u8>, max: usize) -> Result<Response, FetchError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await.map_err(io)?;
        let addr = listener.local_addr().map_err(io)?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await?);
            }
            stream.write_all(&answer).await?;
            stream.read_u8().await
        });
        let request = hyper::Request::builder().uri("/").body(Full::new(Bytes::new())).map_err(io)?;
        let asked = exchange(TcpStream::connect(addr).await.map_err(io)?, request, max).await;
        server.abort();
        asked
    }

    fn saying(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    /// Users name the servers: what those answer must not take the control plane's memory.
    #[tokio::test]
    async fn long_answers_share_a_room_and_short_ones_need_none() {
        let max = 256 * 1024;
        let long = serde_json::json!({ "groups": vec!["a group of an ordinary length"; 4_000] }).to_string();
        assert!((UNCOUNTED_MAX..max).contains(&long.len()));
        let one = asked(saying(&long), max).await.unwrap();
        assert_eq!(ROOM.available_permits(), ROOM_KIB - long.len().div_ceil(1024), "as much as it says it has");
        assert_eq!(one.json().unwrap()["groups"].as_array().unwrap().len(), 4_000);
        drop(one);
        let in_pieces =
            format!("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{long}\r\n0\r\n\r\n", long.len());
        let one = asked(in_pieces.into_bytes(), max).await.unwrap();
        assert_eq!(ROOM.available_permits(), ROOM_KIB - 256, "as much as it might have become");
        assert_eq!(one.body.len(), long.len());
        drop(one);

        let all = ROOM.acquire_many(u32::try_from(ROOM_KIB).unwrap()).await.unwrap();
        let short = asked(saying(&"a".repeat(UNCOUNTED_MAX)), max).await.unwrap();
        assert_eq!(short.body.len(), UNCOUNTED_MAX);
        let mut waits = tokio::spawn(asked(saying(&long), max));
        assert!(tokio::time::timeout(Duration::from_millis(300), &mut waits).await.is_err(), "it waits for its room");
        drop(all);
        assert_eq!(waits.await.unwrap().unwrap().body.len(), long.len());
        assert_eq!(ROOM.available_permits(), ROOM_KIB);

        assert_eq!(asked(saying(&"a".repeat(max + 1)), max).await.unwrap_err(), FetchError::TooLarge);
        assert_eq!(ROOM.available_permits(), ROOM_KIB);

        // Who only wants to know how it went is told, whatever comes after that.
        let head = asked(saying(&"a".repeat(max + 1)), 0).await.unwrap();
        assert_eq!(
            (head.status, head.header("content-length"), head.body.len()),
            (hyper::StatusCode::OK, Some("262145"), 0)
        );
    }

    #[tokio::test]
    async fn an_answer_of_very_many_values_is_no_json() {
        let of = |piece: &str, times: usize| format!("[{}0]", piece.repeat(times));
        let max = 64 * 1024;
        // By the reckoning for the bodies of requests ([`weight`]).
        for (piece, most) in [("{},", 1_000), (r#"{"":0},"#, 590), ("0,", 3_000)] {
            assert!(asked(saying(&of(piece, most)), max).await.unwrap().json().is_some(), "{piece}");
            assert!(asked(saying(&of(piece, most + most / 10)), max).await.unwrap().json().is_none(), "{piece}");
        }
    }

    #[tokio::test]
    async fn a_head_has_an_end() {
        let with = |bytes: usize| {
            let long = "a".repeat(bytes);
            format!("HTTP/1.1 200 OK\r\nx-long: {long}\r\ncontent-length: 0\r\n\r\n").into_bytes()
        };
        assert!(asked(with(HEAD_MAX - 1_024), 1_024).await.unwrap().header("x-long").is_some());
        assert!(matches!(asked(with(HEAD_MAX), 1_024).await, Err(FetchError::Io(_))));
    }
}
