//! A small S3 client for backup retention: lists and deletes the objects
//! under a deleted database's prefix (`databases/<id>/`) once its retention
//! has passed. Requests are signed with SigV4 query signatures (rusty-s3)
//! and sent over our own HTTP/1.1 client (hyper; rustls with the Mozilla
//! roots for `https` endpoints, since the image has no CA bundle).

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rusty_s3::actions::ObjectIdentifier;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::BackupStorage;

const SIGN_FOR: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(30);
/// S3 list and delete-result bodies stay well under this.
const BODY_MAX: usize = 8 << 20;
/// S3 deletes at most 1 000 keys per request.
const DELETE_BATCH: usize = 1000;

#[derive(Debug)]
pub struct S3Error(String);

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for S3Error {}

fn err(message: impl std::fmt::Display) -> S3Error {
    S3Error(message.to_string())
}

pub struct S3Client {
    bucket: Bucket,
    credentials: Credentials,
    tls: TlsConnector,
}

impl S3Client {
    pub fn new(storage: &BackupStorage, provider: Arc<rustls::crypto::CryptoProvider>) -> Result<Self, S3Error> {
        let endpoint: url::Url = storage.endpoint.parse().map_err(err)?;
        let style = if storage.force_path_style { UrlStyle::Path } else { UrlStyle::VirtualHost };
        let bucket = Bucket::new(endpoint, style, storage.bucket.clone(), storage.region.clone()).map_err(err)?;
        let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(err)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            bucket,
            credentials: Credentials::new(storage.access_key_id.clone(), storage.secret_access_key.clone()),
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    /// Deletes every object under `prefix`; returns how many were deleted.
    pub async fn delete_prefix(&self, prefix: &str) -> Result<usize, S3Error> {
        let mut deleted = 0;
        loop {
            // Always list from the start: deleted keys are gone.
            let mut list = self.bucket.list_objects_v2(Some(&self.credentials));
            list.with_prefix(prefix);
            list.with_max_keys(DELETE_BATCH);
            let url = list.sign(SIGN_FOR);
            let (status, body) = self.send(hyper::Method::GET, &url, None).await?;
            if !status.is_success() {
                return Err(err(format_args!("list {prefix}: HTTP {status}")));
            }
            let text = std::str::from_utf8(&body).map_err(err)?;
            let listing = rusty_s3::actions::ListObjectsV2::parse_response(text).map_err(err)?;
            if listing.contents.is_empty() {
                return Ok(deleted);
            }
            let keys: Vec<ObjectIdentifier> = listing
                .contents
                .into_iter()
                .filter(|o| o.key.starts_with(prefix))
                .map(|o| ObjectIdentifier::new(o.key))
                .collect();
            if keys.is_empty() {
                return Ok(deleted);
            }
            let count = keys.len();
            let mut action = self.bucket.delete_objects(Some(&self.credentials), keys.iter());
            action.set_quiet(true);
            let url = action.sign(SIGN_FOR);
            let (body, md5) = action.body_with_md5();
            let (status, response) = self.send(hyper::Method::POST, &url, Some((body, md5))).await?;
            if !status.is_success() {
                return Err(err(format_args!("delete under {prefix}: HTTP {status}")));
            }
            let text = std::str::from_utf8(&response).map_err(err)?;
            let result = rusty_s3::actions::DeleteObjectsResponse::parse(text).map_err(err)?;
            if let Some(first) = result.errors.first() {
                return Err(err(format_args!("delete {}: {}", first.key, first.code)));
            }
            deleted += count;
        }
    }

    async fn send(
        &self,
        method: hyper::Method,
        url: &url::Url,
        body: Option<(String, String)>,
    ) -> Result<(hyper::StatusCode, Bytes), S3Error> {
        tokio::time::timeout(TIMEOUT, self.send_inner(method, url, body))
            .await
            .map_err(|_| err("S3 request timed out"))?
    }

    async fn send_inner(
        &self,
        method: hyper::Method,
        url: &url::Url,
        body: Option<(String, String)>,
    ) -> Result<(hyper::StatusCode, Bytes), S3Error> {
        let host = url.host_str().ok_or_else(|| err("endpoint without host"))?.to_owned();
        let port = url.port_or_known_default().ok_or_else(|| err("endpoint without port"))?;
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let path = &url[url::Position::BeforePath..];
        let mut request = hyper::Request::builder().method(method).uri(path).header(hyper::header::HOST, authority);
        let payload = match body {
            Some((text, md5)) => {
                request = request.header("content-md5", md5).header(hyper::header::CONTENT_TYPE, "application/xml");
                Bytes::from(text)
            }
            None => Bytes::new(),
        };
        let request = request.body(Full::new(payload)).map_err(err)?;
        let tcp = TcpStream::connect((host.trim_start_matches('[').trim_end_matches(']'), port)).await.map_err(err)?;
        let _ = tcp.set_nodelay(true);
        let response = if url.scheme() == "https" {
            let name =
                ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']').to_owned()).map_err(err)?;
            let tls = self.tls.connect(name, tcp).await.map_err(err)?;
            exchange(tls, request).await?
        } else {
            exchange(tcp, request).await?
        };
        Ok(response)
    }
}

async fn exchange<S>(io: S, request: hyper::Request<Full<Bytes>>) -> Result<(hyper::StatusCode, Bytes), S3Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await.map_err(err)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(err)?;
        let status = response.status();
        let body = Limited::new(response.into_body(), BODY_MAX).collect().await.map_err(err)?.to_bytes();
        Ok((status, body))
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn builds_path_style_urls() {
        let storage = BackupStorage {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "oxarium-backups".into(),
            access_key_id: "key".into(),
            secret_access_key: "secret".into(),
            force_path_style: true,
        };
        let provider = crate::fleet::tls::provider();
        let client = S3Client::new(&storage, provider).expect("client");
        let mut list = client.bucket.list_objects_v2(Some(&client.credentials));
        list.with_prefix("databases/x/");
        let url = list.sign(SIGN_FOR);
        let text = url.as_str();
        assert!(text.starts_with("http://127.0.0.1:9000/oxarium-backups/?"), "{text}");
        assert!(text.contains("list-type=2") && text.contains("prefix=databases%2Fx%2F"), "{text}");
        assert!(text.contains("X-Amz-Signature="), "{text}");
    }
}
