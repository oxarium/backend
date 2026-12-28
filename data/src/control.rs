//! The control plane's `data` listener: `GET /agent/v1/data/*` over TLS 1.3 with the service's
//! certificate (identity `data`), one HTTP/1.1 request per connection. The address comes from the
//! environment (the instance looks up no names); the certificate is checked for the host of the
//! control plane's URL.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The largest answer read: a snapshot of every project with the API on, or 10 000 revocations.
pub const MAX_ANSWER: usize = 16 << 20;

/// What a long-poll asks the control plane to wait at most (it answers `204` then).
pub const WAIT_S: u64 = 55;

#[derive(Debug)]
pub enum ControlError {
    Io(std::io::Error),
    Tls(std::io::Error),
    Http(hyper::Error),
    Status(u16),
    TooLarge,
    Timeout,
    Bad(String),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o: {e}"),
            Self::Tls(e) => write!(f, "tls: {e}"),
            Self::Http(e) => write!(f, "http: {e}"),
            Self::Status(s) => write!(f, "status {s}"),
            Self::TooLarge => f.write_str("the answer is too large"),
            Self::Timeout => f.write_str("timed out"),
            Self::Bad(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ControlError {}

pub struct Control {
    /// Swapped when the identity is renewed.
    tls: std::sync::RwLock<Arc<rustls::ClientConfig>>,
    addr: SocketAddr,
    name: ServerName<'static>,
    /// The `Host` header: the control plane URL's host.
    host: String,
}

/// An answer: `None` for `204` (the wait ended with nothing new).
pub type Answer = Option<Bytes>;

impl Control {
    /// `addr`: `OXARIUM_DATA_CONTROL_PLANE`; `url`: `OXARIUM_CONTROL_PLANE_URL` (only its host is
    /// used, for the certificate and the `Host` header).
    pub fn new(tls: Arc<rustls::ClientConfig>, addr: SocketAddr, url: &str) -> Result<Self, ControlError> {
        let host = host_of(url).ok_or_else(|| ControlError::Bad(format!("no host in {url:?}")))?;
        let name = ServerName::try_from(host.clone()).map_err(|e| ControlError::Bad(e.to_string()))?;
        Ok(Self { tls: std::sync::RwLock::new(tls), addr, name, host })
    }

    /// The configuration with a renewed certificate.
    pub fn set_tls(&self, tls: Arc<rustls::ClientConfig>) {
        *self.tls.write().unwrap_or_else(std::sync::PoisonError::into_inner) = tls;
    }

    /// `GET path_and_query`, answered within `within`.
    pub async fn get(&self, path_and_query: &str, within: Duration) -> Result<Answer, ControlError> {
        tokio::time::timeout(within, self.get_inner(path_and_query)).await.map_err(|_| ControlError::Timeout)?
    }

    /// `POST path` with a JSON body, answered within `within`.
    pub async fn post(&self, path: &str, body: Bytes, within: Duration) -> Result<Answer, ControlError> {
        tokio::time::timeout(within, self.send(hyper::Method::POST, path, body))
            .await
            .map_err(|_| ControlError::Timeout)?
    }

    async fn get_inner(&self, path_and_query: &str) -> Result<Answer, ControlError> {
        self.send(hyper::Method::GET, path_and_query, Bytes::new()).await
    }

    async fn send(&self, method: hyper::Method, path_and_query: &str, body: Bytes) -> Result<Answer, ControlError> {
        let tcp = TcpStream::connect(self.addr).await.map_err(ControlError::Io)?;
        tcp.set_nodelay(true).map_err(ControlError::Io)?;
        let config = self.tls.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let tls = TlsConnector::from(config).connect(self.name.clone(), tcp).await.map_err(ControlError::Tls)?;
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(ControlError::Http)?;
        let driver = tokio::spawn(conn);
        let mut request =
            hyper::Request::builder().method(method).uri(path_and_query).header(hyper::header::HOST, &self.host);
        if !body.is_empty() {
            request = request.header(hyper::header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .header(hyper::header::USER_AGENT, concat!("oxa-data/", env!("CARGO_PKG_VERSION")))
            .body(http_body_util::Full::new(body))
            .map_err(|e| ControlError::Bad(e.to_string()))?;
        let answer = send.send_request(request).await.map_err(ControlError::Http);
        let answer = match answer {
            Ok(response) => read(response).await,
            Err(e) => Err(e),
        };
        driver.abort();
        answer
    }
}

async fn read(response: hyper::Response<Incoming>) -> Result<Answer, ControlError> {
    let status = response.status().as_u16();
    if status == 204 {
        return Ok(None);
    }
    if status != 200 {
        return Err(ControlError::Status(status));
    }
    let mut body = response.into_body();
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(ControlError::Http)?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > MAX_ANSWER {
                return Err(ControlError::TooLarge);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(Some(out.freeze()))
}

/// The host of an `https://host[:port][/…]` URL, lower case.
pub fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Follows `/agent/v1/data/projects`: every new snapshot goes to `on`. Never returns; a failed
/// long-poll is tried again after [`backoff`], and what was taken stays in use meanwhile.
pub async fn follow_projects(control: &Control, mut on: impl FnMut(crate::snapshot::Snapshot)) {
    let mut since: i64 = 0;
    let mut failures = 0;
    loop {
        let path = format!("/agent/v1/data/projects?since={since}&wait={WAIT_S}");
        let taken = match control.get(&path, Duration::from_secs(WAIT_S + 10)).await {
            Ok(None) => Ok(()),
            Ok(Some(body)) => match serde_json::from_slice::<crate::snapshot::Snapshot>(&body) {
                Ok(snapshot) => {
                    since = snapshot.generation;
                    on(snapshot);
                    Ok(())
                }
                Err(e) => Err(ControlError::Bad(format!("the snapshot: {e}"))),
            },
            Err(e) => Err(e),
        };
        match taken {
            Ok(()) => failures = 0,
            Err(e) => {
                tracing::warn!(error = %e, "the projects long-poll failed");
                tokio::time::sleep(backoff(failures)).await;
                failures += 1;
            }
        }
    }
}

/// Follows `/agent/v1/data/revocations` into `store`. Never returns. Until the first answer the
/// store's `seq` is `None`, and nothing that needs a token is served. `on` is told in which projects
/// something has ended, once the store knows it.
pub async fn follow_revocations(
    control: &Control,
    store: &std::sync::RwLock<crate::revocations::Revocations>,
    now: impl Fn() -> i64,
    on: impl Fn(&HashSet<String>),
) {
    let mut failures = 0;
    loop {
        let since = store.read().unwrap_or_else(std::sync::PoisonError::into_inner).seq;
        let path = match since {
            Some(seq) => format!("/agent/v1/data/revocations?since={seq}&wait={WAIT_S}"),
            None => format!("/agent/v1/data/revocations?wait={WAIT_S}"),
        };
        let taken = match control.get(&path, Duration::from_secs(WAIT_S + 10)).await {
            Ok(None) => Ok(()),
            Ok(Some(body)) => match serde_json::from_slice::<crate::revocations::Answer>(&body) {
                Ok(answer) => {
                    let projects = answer.entries.iter().map(|entry| entry.project_id.clone()).collect();
                    {
                        let mut s = store.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                        s.apply(answer, now());
                        s.prune(now());
                    }
                    on(&projects);
                    Ok(())
                }
                Err(e) => Err(ControlError::Bad(format!("the revocations: {e}"))),
            },
            Err(e) => Err(e),
        };
        match taken {
            Ok(()) => failures = 0,
            Err(e) => {
                tracing::warn!(error = %e, "the revocations long-poll failed");
                tokio::time::sleep(backoff(failures)).await;
                failures += 1;
            }
        }
    }
}

/// Backoff after a failed long-poll: 1 s, doubling, at most 60 s (`fleet-protocol.md`).
pub fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.min(6)).min(Duration::from_secs(60))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{backoff, host_of};

    #[test]
    fn the_host_is_taken_from_the_url() {
        assert_eq!(host_of("https://cp.example.com").as_deref(), Some("cp.example.com"));
        assert_eq!(host_of("https://CP.example.com:8443/x?y").as_deref(), Some("cp.example.com"));
        assert_eq!(host_of("https://[fd00::1]:8443/").as_deref(), Some("fd00::1"));
        assert_eq!(host_of("http://cp.example.com"), None, "TLS only");
        assert_eq!(host_of("https://user@cp.example.com"), None);
        assert_eq!(host_of("https://"), None);
    }

    #[test]
    fn backoff_doubles_up_to_a_minute() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(3), Duration::from_secs(8));
        assert_eq!(backoff(9), Duration::from_secs(60));
    }
}
