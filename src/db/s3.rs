//! A small S3 client: lists and deletes the objects under a deleted
//! database's prefix (`databases/<id>/`) once its retention has passed,
//! presigns uploads (log chunks, source archives) and reads and writes
//! single objects (logs). Requests are signed with SigV4 query signatures (rusty-s3)
//! and sent over our own HTTP/1.1 client (hyper; rustls with the Mozilla
//! roots for `https` endpoints, since the image has no CA bundle).

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rusty_s3::actions::ObjectIdentifier;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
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
/// The most of an object that waits here between two pieces of [`S3Client::read`].
const PIECE_MAX: usize = 64 * 1024;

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
    /// `BACKUP_S3_PREFIX`: callers name keys without it.
    prefix: String,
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
            prefix: storage.prefix.clone(),
        })
    }

    /// The bucket key of `key` (under `BACKUP_S3_PREFIX`).
    fn full(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }

    /// A URL that accepts one `PUT` of exactly `length` bytes to `key`
    /// (the signed `content-length` caps the upload).
    pub fn presign_put(&self, key: &str, length: Option<u64>, valid: Duration) -> url::Url {
        let key = self.full(key);
        let mut action = self.bucket.put_object(Some(&self.credentials), &key);
        if let Some(length) = length {
            action.headers_mut().insert("content-length", length.to_string());
        }
        action.sign(valid)
    }

    /// A URL that reads `key`.
    pub fn presign_get(&self, key: &str, valid: Duration) -> url::Url {
        self.bucket.get_object(Some(&self.credentials), &self.full(key)).sign(valid)
    }

    /// The object's bytes (`None`: no such object).
    pub async fn get(&self, key: &str) -> Result<Option<Bytes>, S3Error> {
        let url = self.bucket.get_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let (status, _, body) = self.send_raw(hyper::Method::GET, &url, Payload::None).await?;
        match status {
            hyper::StatusCode::NOT_FOUND => Ok(None),
            s if s.is_success() => Ok(Some(body)),
            s => Err(err(format_args!("get {key}: HTTP {s}"))),
        }
    }

    /// The object's size (`None`: no such object).
    pub async fn size(&self, key: &str) -> Result<Option<u64>, S3Error> {
        let url = self.bucket.head_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let (status, headers, _) = self.send_raw(hyper::Method::HEAD, &url, Payload::None).await?;
        match status {
            hyper::StatusCode::NOT_FOUND => Ok(None),
            s if s.is_success() => Ok(Some(
                headers
                    .get(hyper::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            )),
            s => Err(err(format_args!("head {key}: HTTP {s}"))),
        }
    }

    pub async fn put(&self, key: &str, bytes: Bytes) -> Result<(), S3Error> {
        let url = self.bucket.put_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let (status, _, _) = self.send_raw(hyper::Method::PUT, &url, Payload::Raw(bytes)).await?;
        if status.is_success() { Ok(()) } else { Err(err(format_args!("put {key}: HTTP {status}"))) }
    }

    /// Like [`Self::put`], with the headers a public bucket serves it with
    /// (the status page).
    pub async fn put_typed(
        &self,
        key: &str,
        bytes: Bytes,
        content_type: &'static str,
        cache_control: &'static str,
    ) -> Result<(), S3Error> {
        let url = self.bucket.put_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let payload = Payload::Typed { bytes, content_type, cache_control };
        let (status, _, _) = self.send_raw(hyper::Method::PUT, &url, payload).await?;
        if status.is_success() { Ok(()) } else { Err(err(format_args!("put {key}: HTTP {status}"))) }
    }

    /// Uploads exactly `len` bytes received from `parts` to `key` in one `PUT`, as they come
    /// (never whole in memory). An error received, or fewer bytes, aborts the upload: S3 keeps
    /// nothing of it. A slow uplink may take hours; nothing moving for 60 s ends it.
    pub async fn put_stream(
        &self,
        key: &str,
        len: u64,
        parts: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    ) -> Result<(), S3Error> {
        let url = self.bucket.put_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        const STALL: Duration = Duration::from_secs(60);
        let body = ChannelBody::new(parts, len);
        let (start, moved) = (body.start, body.moved.clone());
        let request = Self::builder(hyper::Method::PUT, &url)?
            .header(hyper::header::CONTENT_LENGTH, len)
            .body(body)
            .map_err(err)?;
        let send = self.dispatch(&url, request);
        tokio::pin!(send);
        let (status, _, _) = loop {
            tokio::select! {
                answer = &mut send => break answer?,
                () = tokio::time::sleep(Duration::from_secs(5)) => {
                    let last = Duration::from_millis(moved.load(std::sync::atomic::Ordering::Relaxed));
                    if start.elapsed().saturating_sub(last) > STALL {
                        return Err(err(format_args!("put {key}: nothing moved for {} s", STALL.as_secs())));
                    }
                }
            }
        };
        if status.is_success() { Ok(()) } else { Err(err(format_args!("put {key}: HTTP {status}"))) }
    }

    /// The keys under `prefix` (without `BACKUP_S3_PREFIX`), at most `max_pages` pages of 1 000;
    /// an error when there are more.
    pub async fn list_keys(&self, prefix: &str, max_pages: usize) -> Result<Vec<String>, S3Error> {
        let full = &self.full(prefix);
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..max_pages {
            let mut list = self.bucket.list_objects_v2(Some(&self.credentials));
            list.with_prefix(full);
            list.with_max_keys(DELETE_BATCH);
            if let Some(token) = &token {
                list.with_continuation_token(token.clone());
            }
            let url = list.sign(SIGN_FOR);
            let (status, body) = self.send(hyper::Method::GET, &url, None).await?;
            if !status.is_success() {
                return Err(err(format_args!("list {prefix}: HTTP {status}")));
            }
            let text = std::str::from_utf8(&body).map_err(err)?;
            let listing = rusty_s3::actions::ListObjectsV2::parse_response(text).map_err(err)?;
            keys.extend(
                listing.contents.into_iter().filter_map(|o| o.key.strip_prefix(&self.prefix).map(str::to_owned)),
            );
            match listing.next_continuation_token {
                Some(next) => token = Some(next),
                None => return Ok(keys),
            }
        }
        Err(err(format_args!("list {prefix}: more than {max_pages} pages")))
    }

    /// The names of the folders right under `prefix`; the first 1 000.
    pub async fn folders(&self, prefix: &str) -> Result<Vec<String>, S3Error> {
        let full = &self.full(prefix);
        let mut list = self.bucket.list_objects_v2(Some(&self.credentials));
        list.with_prefix(full);
        list.with_delimiter("/");
        list.with_max_keys(DELETE_BATCH);
        let (status, body) = self.send(hyper::Method::GET, &list.sign(SIGN_FOR), None).await?;
        if !status.is_success() {
            return Err(err(format_args!("list {prefix}: HTTP {status}")));
        }
        let text = std::str::from_utf8(&body).map_err(err)?;
        let listing = rusty_s3::actions::ListObjectsV2::parse_response(text).map_err(err)?;
        let name = |folder: &str| Some(folder.strip_prefix(full)?.strip_suffix('/')?.to_owned());
        Ok(listing.common_prefixes.iter().filter_map(|p| name(&p.prefix)).collect())
    }

    /// Deletes the given objects (missing ones count as deleted).
    pub async fn delete_keys(&self, keys: &[String]) -> Result<(), S3Error> {
        for batch in keys.chunks(DELETE_BATCH) {
            let ids: Vec<ObjectIdentifier> = batch.iter().map(|k| ObjectIdentifier::new(self.full(k))).collect();
            let mut action = self.bucket.delete_objects(Some(&self.credentials), ids.iter());
            action.set_quiet(true);
            let url = action.sign(SIGN_FOR);
            let (body, md5) = action.body_with_md5();
            let (status, response) = self.send(hyper::Method::POST, &url, Some((body, md5))).await?;
            if !status.is_success() {
                return Err(err(format_args!("delete objects: HTTP {status}")));
            }
            let text = std::str::from_utf8(&response).map_err(err)?;
            let result = rusty_s3::actions::DeleteObjectsResponse::parse(text).map_err(err)?;
            if let Some(first) = result.errors.first() {
                return Err(err(format_args!("delete {}: {}", first.key, first.code)));
            }
        }
        Ok(())
    }

    /// Deletes every object under `prefix`; returns how many were deleted.
    /// Bytes of every object under `prefix` (pages of 1 000 keys; at most
    /// `max_pages` pages, `None` when there are more).
    pub async fn prefix_bytes(&self, prefix: &str, max_pages: usize) -> Result<Option<u64>, S3Error> {
        let prefix = &self.full(prefix);
        let mut total = 0u64;
        let mut token: Option<String> = None;
        for _ in 0..max_pages {
            let mut list = self.bucket.list_objects_v2(Some(&self.credentials));
            list.with_prefix(prefix);
            list.with_max_keys(DELETE_BATCH);
            if let Some(token) = &token {
                list.with_continuation_token(token.clone());
            }
            let url = list.sign(SIGN_FOR);
            let (status, body) = self.send(hyper::Method::GET, &url, None).await?;
            if !status.is_success() {
                return Err(err(format_args!("list {prefix}: HTTP {status}")));
            }
            let text = std::str::from_utf8(&body).map_err(err)?;
            let listing = rusty_s3::actions::ListObjectsV2::parse_response(text).map_err(err)?;
            total += listing.contents.iter().filter(|o| o.key.starts_with(prefix)).filter_map(|o| o.size).sum::<u64>();
            match listing.next_continuation_token {
                Some(next) => token = Some(next),
                None => return Ok(Some(total)),
            }
        }
        Ok(None)
    }

    pub async fn delete_prefix(&self, prefix: &str) -> Result<usize, S3Error> {
        let prefix = &self.full(prefix);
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
        let payload = match body {
            Some((text, md5)) => Payload::Xml(text, md5),
            None => Payload::None,
        };
        let (status, _, bytes) = self.send_raw(method, url, payload).await?;
        Ok((status, bytes))
    }

    async fn send_raw(&self, method: hyper::Method, url: &url::Url, body: Payload) -> Result<Answer, S3Error> {
        tokio::time::timeout(TIMEOUT, self.send_inner(method, url, body))
            .await
            .map_err(|_| err("S3 request timed out"))?
    }

    /// A request to `url` with its path and `Host`.
    fn builder(method: hyper::Method, url: &url::Url) -> Result<http::request::Builder, S3Error> {
        let host = url.host_str().ok_or_else(|| err("endpoint without host"))?;
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        let path = &url[url::Position::BeforePath..];
        Ok(hyper::Request::builder().method(method).uri(path).header(hyper::header::HOST, authority))
    }

    async fn send_inner(&self, method: hyper::Method, url: &url::Url, body: Payload) -> Result<Answer, S3Error> {
        let mut request = Self::builder(method, url)?;
        let payload = match body {
            Payload::Xml(text, md5) => {
                request = request.header("content-md5", md5).header(hyper::header::CONTENT_TYPE, "application/xml");
                Bytes::from(text)
            }
            Payload::Raw(bytes) => bytes,
            Payload::Typed { bytes, content_type, cache_control } => {
                request = request
                    .header(hyper::header::CONTENT_TYPE, content_type)
                    .header(hyper::header::CACHE_CONTROL, cache_control);
                bytes
            }
            Payload::None => Bytes::new(),
        };
        let request = request.body(Full::new(payload)).map_err(err)?;
        self.dispatch(url, request).await
    }

    /// Sends `request` to `url`'s host and reads the answer.
    async fn dispatch<B>(&self, url: &url::Url, request: hyper::Request<B>) -> Result<Answer, S3Error>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (status, headers, body) = exchange(self.connect(url).await?, request, None).await?;
        Ok((status, headers, body.unwrap_or_default()))
    }

    /// A connection to `url`'s host, TLS for `https`.
    async fn connect(&self, url: &url::Url) -> Result<Box<dyn Io>, S3Error> {
        // Another server: a background pass gives its turn back first (`turns.rs`).
        crate::turns::outside();
        let host = url.host_str().ok_or_else(|| err("endpoint without host"))?.to_owned();
        let port = url.port_or_known_default().ok_or_else(|| err("endpoint without port"))?;
        let tcp = crate::outbound::dial_host(&host, port).await.map_err(err)?;
        if url.scheme() == "https" {
            let name =
                ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']').to_owned()).map_err(err)?;
            Ok(Box::new(self.tls.connect(name, tcp).await.map_err(err)?))
        } else {
            Ok(Box::new(tcp))
        }
    }

    /// Opens the object at `key` (`None`: no such object): its length, and its bytes, which come
    /// only as fast as they are taken.
    pub async fn read(&self, key: &str) -> Result<Option<(u64, Arriving)>, S3Error> {
        tokio::time::timeout(TIMEOUT, self.open(key)).await.map_err(|_| err("S3 request timed out"))?
    }

    async fn open(&self, key: &str) -> Result<Option<(u64, Arriving)>, S3Error> {
        let url = self.bucket.get_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let request = Self::builder(hyper::Method::GET, &url)?.body(Full::new(Bytes::new())).map_err(err)?;
        let io = hyper_util::rt::TokioIo::new(self.connect(&url).await?);
        let mut http = hyper::client::conn::http1::Builder::new();
        let (mut sender, conn) = http.max_buf_size(PIECE_MAX).handshake(io).await.map_err(err)?;
        let connection = Connection(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let response = sender.send_request(request).await.map_err(err)?;
        match response.status() {
            hyper::StatusCode::NOT_FOUND => return Ok(None),
            s if s.is_success() => {}
            s => return Err(err(format_args!("get {key}: HTTP {s}"))),
        }
        let length = response.headers().get(hyper::header::CONTENT_LENGTH);
        let length = length.and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        let length = length.ok_or_else(|| err(format_args!("get {key}: no length")))?;
        Ok(Some((length, Arriving { body: response.into_body(), _sender: sender, _connection: connection })))
    }

    /// Writes the object at `key` into `file` as it arrives (never whole in memory); its length,
    /// `None`: no such object. Nothing arriving for 60 s ends it.
    pub async fn get_to_file(&self, key: &str, file: &mut tokio::fs::File) -> Result<Option<u64>, S3Error> {
        let url = self.bucket.get_object(Some(&self.credentials), &self.full(key)).sign(SIGN_FOR);
        let request = Self::builder(hyper::Method::GET, &url)?.body(Full::new(Bytes::new())).map_err(err)?;
        let (status, _, _) = exchange(self.connect(&url).await?, request, Some(file)).await?;
        match status {
            hyper::StatusCode::NOT_FOUND => Ok(None),
            s if s.is_success() => {
                use tokio::io::AsyncWriteExt;
                file.flush().await.map_err(err)?;
                let len = file.metadata().await.map_err(err)?.len();
                Ok(Some(len))
            }
            s => Err(err(format_args!("get {key}: HTTP {s}"))),
        }
    }
}

/// The bytes of an object as they are asked for ([`S3Client::read`]); its connection ends with it.
pub struct Arriving {
    body: hyper::body::Incoming,
    _sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    _connection: Connection,
}

/// The task of a connection.
struct Connection(tokio::task::JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl hyper::body::Body for Arriving {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, hyper::Error>>> {
        std::pin::Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// A connection to an S3 endpoint, plain or TLS.
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

enum Payload {
    None,
    /// An XML body with its MD5.
    Xml(String, String),
    Raw(Bytes),
    /// A body with its content type and cache control.
    Typed {
        bytes: Bytes,
        content_type: &'static str,
        cache_control: &'static str,
    },
}

type Answer = (hyper::StatusCode, hyper::HeaderMap, Bytes);

/// Exactly `left` bytes from a channel as a body; the channel closing early is an error.
pub struct ChannelBody {
    parts: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    left: u64,
    start: tokio::time::Instant,
    /// When it last moved, in ms after `start` (its end counts too).
    moved: Arc<std::sync::atomic::AtomicU64>,
}

impl ChannelBody {
    pub fn new(parts: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>, length: u64) -> Self {
        Self { parts, left: length, start: tokio::time::Instant::now(), moved: Arc::default() }
    }
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        use std::task::Poll;
        let this = &mut *self;
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let fail = |text: &str| Poll::Ready(Some(Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, text))));
        match this.parts.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => fail("the data ended before its length"),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Some(Ok(data))) if data.len() as u64 > this.left => fail("the data is longer than its length"),
            Poll::Ready(Some(Ok(data))) => {
                this.left -= data.len() as u64;
                let at = u64::try_from(this.start.elapsed().as_millis()).unwrap_or(u64::MAX);
                this.moved.store(at, std::sync::atomic::Ordering::Relaxed);
                Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.left)
    }
}

/// Sends `request` and reads the answer: its body in memory (up to `BODY_MAX`), or, with `into`
/// and a success, written to that file as it arrives (the body in the answer is then `None`).
async fn exchange<S, B>(
    io: S,
    request: hyper::Request<B>,
    into: Option<&mut tokio::fs::File>,
) -> Result<(hyper::StatusCode, hyper::HeaderMap, Option<Bytes>), S3Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await.map_err(err)?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(err)?;
        let status = response.status();
        let headers = response.headers().clone();
        let Some(file) = into.filter(|_| status.is_success()) else {
            let body = Limited::new(response.into_body(), BODY_MAX).collect().await.map_err(err)?.to_bytes();
            return Ok((status, headers, Some(body)));
        };
        use tokio::io::AsyncWriteExt;
        let mut body = response.into_body();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(60), body.frame())
                .await
                .map_err(|_| err("nothing arrived for 60 s"))?;
            match frame {
                None => break,
                Some(frame) => {
                    if let Ok(data) = frame.map_err(err)?.into_data() {
                        file.write_all(&data).await.map_err(err)?;
                    }
                }
            }
        }
        Ok((status, headers, None))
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
            prefix: String::new(),
        };
        let provider = crate::fleet::tls::provider();
        let client = S3Client::new(&storage, provider).expect("client");
        let mut list = client.bucket.list_objects_v2(Some(&client.credentials));
        list.with_prefix("databases/x/");
        let url = list.sign(SIGN_FOR);
        let text = url.as_str();
        assert!(text.starts_with("http://127.0.0.1:9000/oxarium-backups/?"), "{text}");
        assert!(text.contains("list-type=2") && text.contains("prefix=databases%2Fx%2F"), "{text}");
        let shared =
            S3Client::new(&BackupStorage { prefix: "dev/alice/".into(), ..storage }, crate::fleet::tls::provider())
                .expect("client");
        let get = shared.presign_get("databases/x/base", SIGN_FOR);
        assert!(get.path().ends_with("/oxarium-backups/dev/alice/databases/x/base"), "{get}");
        assert_eq!(shared.full("logs/a"), "dev/alice/logs/a", "every key under BACKUP_S3_PREFIX");
        assert!(text.contains("X-Amz-Signature="), "{text}");
    }
}
