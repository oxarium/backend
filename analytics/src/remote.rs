//! The bucket (R2 in the cloud) every flush is copied to: keys are
//! `<prefix>env=<id>/day=<YYYY-MM-DD>/part-….parquet`, the same as the local
//! layout under `events/`. Requests are signed with SigV4 query signatures
//! (rusty-s3) and sent over a small HTTP/1.1 client (hyper; rustls with the
//! Mozilla roots, since the image has no CA bundle), as the backend does.
//! Tests use a local directory in place of a bucket.

use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::RemoteConfig;

const SIGN_FOR: Duration = Duration::from_secs(600);
/// One request, a whole file included.
const TIMEOUT: Duration = Duration::from_secs(300);
const LIST_MAX: usize = 8 << 20;

pub enum Remote {
    S3(Box<S3>),
    #[cfg(test)]
    Dir(PathBuf),
}

pub struct S3 {
    bucket: Bucket,
    credentials: Credentials,
    tls: TlsConnector,
    prefix: String,
}

impl Remote {
    pub fn new(cfg: &RemoteConfig) -> Result<Self, String> {
        let endpoint: url::Url = cfg.endpoint.parse().map_err(|e| format!("OXA_ANALYTICS_S3_ENDPOINT: {e}"))?;
        let style = if cfg.path_style { UrlStyle::Path } else { UrlStyle::VirtualHost };
        let bucket = Bucket::new(endpoint, style, cfg.bucket.clone(), cfg.region.clone()).map_err(|e| e.to_string())?;
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let config = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self::S3(Box::new(S3 {
            bucket,
            credentials: Credentials::new(cfg.access_key_id.clone(), cfg.secret_access_key.clone()),
            tls: TlsConnector::from(Arc::new(config)),
            prefix: cfg.prefix.clone(),
        })))
    }

    /// Copies the file at `path` to `key`.
    pub async fn put_file(&self, key: &str, path: &Path) -> Result<(), String> {
        let bytes = tokio::fs::read(path).await.map_err(|e| format!("{}: {e}", path.display()))?;
        match self {
            Self::S3(s3) => {
                let url = s3.bucket.put_object(Some(&s3.credentials), &s3.full(key)).sign(SIGN_FOR);
                let (status, _) = s3.send(hyper::Method::PUT, &url, Bytes::from(bytes), None).await?;
                if status.is_success() { Ok(()) } else { Err(format!("put {key}: HTTP {status}")) }
            }
            #[cfg(test)]
            Self::Dir(dir) => {
                let to = dir.join(key);
                if let Some(parent) = to.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(to, bytes).map_err(|e| e.to_string())
            }
        }
    }

    /// Every key under `prefix` (without the configured prefix).
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        match self {
            Self::S3(s3) => {
                let full = s3.full(prefix);
                let mut keys = Vec::new();
                let mut token: Option<String> = None;
                loop {
                    let mut list = s3.bucket.list_objects_v2(Some(&s3.credentials));
                    list.with_prefix(&full);
                    list.with_max_keys(1000);
                    if let Some(token) = &token {
                        list.with_continuation_token(token.clone());
                    }
                    let url = list.sign(SIGN_FOR);
                    let (status, body) = s3.send(hyper::Method::GET, &url, Bytes::new(), None).await?;
                    if !status.is_success() {
                        return Err(format!("list {prefix}: HTTP {status}"));
                    }
                    let text = std::str::from_utf8(&body).map_err(|e| e.to_string())?;
                    let listing = rusty_s3::actions::ListObjectsV2::parse_response(text).map_err(|e| e.to_string())?;
                    keys.extend(
                        listing.contents.into_iter().filter_map(|o| o.key.strip_prefix(&s3.prefix).map(str::to_owned)),
                    );
                    match listing.next_continuation_token {
                        Some(next) => token = Some(next),
                        None => return Ok(keys),
                    }
                }
            }
            #[cfg(test)]
            Self::Dir(dir) => {
                fn walk(base: &Path, at: &Path, out: &mut Vec<String>) {
                    for entry in std::fs::read_dir(at).into_iter().flatten().flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            walk(base, &path, out);
                        } else if let Ok(rel) = path.strip_prefix(base) {
                            out.push(rel.to_string_lossy().into_owned());
                        }
                    }
                }
                let mut out = Vec::new();
                walk(dir, dir, &mut out);
                out.retain(|k| k.starts_with(prefix));
                out.sort();
                Ok(out)
            }
        }
    }

    /// Deletes the object at `key` (a missing one counts as deleted).
    pub async fn delete(&self, key: &str) -> Result<(), String> {
        match self {
            Self::S3(s3) => {
                let url = s3.bucket.delete_object(Some(&s3.credentials), &s3.full(key)).sign(SIGN_FOR);
                let (status, _) = s3.send(hyper::Method::DELETE, &url, Bytes::new(), None).await?;
                if status.is_success() || status == hyper::StatusCode::NOT_FOUND {
                    Ok(())
                } else {
                    Err(format!("delete {key}: HTTP {status}"))
                }
            }
            #[cfg(test)]
            Self::Dir(dir) => match std::fs::remove_file(dir.join(key)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            },
        }
    }

    /// Writes the object at `key` to `to` (created or replaced).
    pub async fn get_file(&self, key: &str, to: &Path) -> Result<(), String> {
        match self {
            Self::S3(s3) => {
                let url = s3.bucket.get_object(Some(&s3.credentials), &s3.full(key)).sign(SIGN_FOR);
                let mut file = tokio::fs::File::create(to).await.map_err(|e| format!("{}: {e}", to.display()))?;
                let (status, _) = s3.send(hyper::Method::GET, &url, Bytes::new(), Some(&mut file)).await?;
                if !status.is_success() {
                    return Err(format!("get {key}: HTTP {status}"));
                }
                file.sync_all().await.map_err(|e| e.to_string())
            }
            #[cfg(test)]
            Self::Dir(dir) => std::fs::copy(dir.join(key), to).map(|_| ()).map_err(|e| e.to_string()),
        }
    }
}

/// The *ring* provider, as the backend uses (it builds statically for musl).
/// rustls 0.23.48 deprecates it for lacking post-quantum key exchange; see
/// the backend's SECURITY.md.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl S3 {
    fn full(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }

    /// Sends one request. With `to`, a successful answer's body goes there
    /// as it arrives; otherwise it is returned (at most 8 MiB).
    async fn send(
        &self,
        method: hyper::Method,
        url: &url::Url,
        body: Bytes,
        to: Option<&mut tokio::fs::File>,
    ) -> Result<(hyper::StatusCode, Bytes), String> {
        tokio::time::timeout(TIMEOUT, self.send_inner(method, url, body, to))
            .await
            .map_err(|_| "the bucket did not answer in time".to_owned())?
    }

    async fn send_inner(
        &self,
        method: hyper::Method,
        url: &url::Url,
        body: Bytes,
        to: Option<&mut tokio::fs::File>,
    ) -> Result<(hyper::StatusCode, Bytes), String> {
        let host =
            url.host_str().ok_or("endpoint without host")?.trim_start_matches('[').trim_end_matches(']').to_owned();
        let port = url.port_or_known_default().ok_or("endpoint without port")?;
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        };
        let request = hyper::Request::builder()
            .method(method)
            .uri(&url[url::Position::BeforePath..])
            .header(hyper::header::HOST, authority)
            .body(Full::new(body))
            .map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect((host.as_str(), port)).await.map_err(|e| format!("bucket: {e}"))?;
        let _ = tcp.set_nodelay(true);
        if url.scheme() == "https" {
            let name = ServerName::try_from(host).map_err(|e| e.to_string())?;
            let tls = self.tls.connect(name, tcp).await.map_err(|e| format!("bucket TLS: {e}"))?;
            exchange(tls, request, to).await
        } else {
            exchange(tcp, request, to).await
        }
    }
}

async fn exchange<S>(
    io: S,
    request: hyper::Request<Full<Bytes>>,
    to: Option<&mut tokio::fs::File>,
) -> Result<(hyper::StatusCode, Bytes), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await.map_err(|e| e.to_string())?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
        let status = response.status();
        match to {
            Some(file) if status.is_success() => {
                let mut body = response.into_body();
                while let Some(frame) = body.frame().await {
                    let frame = frame.map_err(|e| e.to_string())?;
                    if let Some(data) = frame.data_ref() {
                        file.write_all(data).await.map_err(|e| e.to_string())?;
                    }
                }
                Ok((status, Bytes::new()))
            }
            _ => {
                let body = Limited::new(response.into_body(), LIST_MAX).collect().await.map_err(|e| e.to_string())?;
                Ok((status, body.to_bytes()))
            }
        }
    }
    .await;
    driver.abort();
    result
}

/// `env=<uuid>/day=<YYYY-MM-DD>/part-….parquet` → (environment, day, file).
pub fn parse_key(key: &str) -> Option<(uuid::Uuid, &str, &str)> {
    let mut parts = key.split('/');
    let env = parts.next()?.strip_prefix("env=")?.parse().ok()?;
    let day = parts.next()?.strip_prefix("day=")?;
    let file = parts.next()?;
    let date = time::macros::format_description!("[year]-[month]-[day]");
    (parts.next().is_none() && time::Date::parse(day, date).is_ok() && crate::query::flush_of(file).is_some())
        .then_some((env, day, file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let env = uuid::Uuid::now_v7();
        let flush = uuid::Uuid::now_v7().simple().to_string();
        let key = format!("env={env}/day=2026-12-01/part-a-1-{flush}-0.parquet");
        assert_eq!(parse_key(&key), Some((env, "2026-12-01", &key[key.rfind('/').unwrap() + 1..])));
        for bad in [
            format!("env={env}/day=2026-12-01/../x-{flush}-0.parquet"),
            format!("env={env}/day=2026-13-01/part-a-{flush}-0.parquet"),
            format!("env={env}/day=2026-12-01/part-a-{flush}-0.parquet/x"),
            "env=nope/day=2026-12-01/part-a-0-0.parquet".to_owned(),
        ] {
            assert_eq!(parse_key(&bad), None, "{bad}");
        }
    }
}
