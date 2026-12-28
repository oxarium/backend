//! A fake S3 endpoint for backup pruning: path-style `ListObjectsV2` and
//! `DeleteObjects` over plain HTTP on 127.0.0.1, objects kept in memory.
//! Requests must carry a SigV4 query signature (not verified).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

pub const BUCKET: &str = "oxarium-backups";
const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// A `tar.zst` of regular files, like the builder's artifacts archive.
pub fn tar_zst(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        header[156] = b'0';
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    ruzstd::encoding::compress_to_vec(out.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
}

#[derive(Clone, Default)]
pub struct FakeS3 {
    pub objects: Arc<Mutex<BTreeSet<String>>>,
    /// Bodies of the objects that were uploaded.
    pub bodies: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    pub requests: Arc<Mutex<Vec<String>>>,
    pub endpoint: String,
    /// Keeps one byte less of every backup object (`.oxp`) than it got (a bucket that lost the end).
    pub cut_uploads: Arc<std::sync::atomic::AtomicBool>,
}

impl FakeS3 {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let s3 = Self { endpoint, ..Self::default() };
        let shared = s3.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { continue };
                let s3 = shared.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let s3 = s3.clone();
                        async move { Ok::<_, Infallible>(s3.handle(req).await) }
                    });
                    let _ =
                        hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await;
                });
            }
        });
        s3
    }

    pub fn put(&self, key: &str) {
        self.objects.lock().unwrap().insert(key.to_owned());
    }

    /// What somebody brings to an address that was signed for them.
    pub fn upload(&self, url: &str, bytes: Vec<u8>) {
        let url: url::Url = url.parse().unwrap();
        let key = url.path().trim_start_matches(&format!("/{BUCKET}/"));
        self.bodies.lock().unwrap().insert(key.to_owned(), bytes);
        self.put(key);
    }

    pub fn keys(&self) -> Vec<String> {
        self.objects.lock().unwrap().iter().cloned().collect()
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let method = req.method().clone();
        let uri = req.uri().clone();
        self.requests.lock().unwrap().push(format!("{method} {uri}"));
        let query = uri.query().unwrap_or_default().to_owned();
        let signed = query.contains("X-Amz-Signature=");
        let body = req.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        if !signed || !uri.path().starts_with(&format!("/{BUCKET}")) {
            return respond(403, "<Error><Code>AccessDenied</Code></Error>".into());
        }
        let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let param = |name: &str| params.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        if method == hyper::Method::GET && param("list-type").as_deref() == Some("2") {
            let prefix = param("prefix").unwrap_or_default();
            let max: usize = param("max-keys").and_then(|v| v.parse().ok()).unwrap_or(1000);
            let under: Vec<String> =
                self.objects.lock().unwrap().iter().filter(|k| k.starts_with(&prefix)).cloned().collect();
            let folder = |key: &String| {
                let rest = param("delimiter").and_then(|d| key[prefix.len()..].split_once(&d).map(|(name, _)| name));
                rest.map(|name| format!("{prefix}{name}/"))
            };
            let folders: BTreeSet<String> = under.iter().filter_map(folder).collect();
            let keys: Vec<String> = under.into_iter().filter(|k| folder(k).is_none()).take(max).collect();
            let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"{NS}\">");
            xml.push_str(&format!("<Name>{BUCKET}</Name><Prefix>{prefix}</Prefix><KeyCount>{}</KeyCount>", keys.len()));
            xml.push_str(&format!("<MaxKeys>{max}</MaxKeys><IsTruncated>false</IsTruncated>"));
            for folder in folders {
                xml.push_str(&format!("<CommonPrefixes><Prefix>{folder}</Prefix></CommonPrefixes>"));
            }
            for key in keys {
                xml.push_str(&format!(
                    "<Contents><Key>{key}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified>\
                     <ETag>&quot;x&quot;</ETag><Size>1</Size><StorageClass>STANDARD</StorageClass></Contents>"
                ));
            }
            xml.push_str("</ListBucketResult>");
            return respond(200, xml);
        }
        let key = uri.path().trim_start_matches(&format!("/{BUCKET}")).trim_start_matches('/').to_owned();
        if !key.is_empty() && method == hyper::Method::PUT {
            self.objects.lock().unwrap().insert(key.clone());
            let mut body = body.to_vec();
            if key.ends_with(".oxp") && self.cut_uploads.load(std::sync::atomic::Ordering::Relaxed) {
                body.pop();
            }
            self.bodies.lock().unwrap().insert(key, body);
            return respond(200, String::new());
        }
        if !key.is_empty() && (method == hyper::Method::GET || method == hyper::Method::HEAD) {
            return match self.bodies.lock().unwrap().get(&key) {
                Some(bytes) if self.objects.lock().unwrap().contains(&key) => Response::builder()
                    .status(200)
                    .header("content-length", bytes.len())
                    .body(Full::new(if method == hyper::Method::HEAD {
                        Bytes::new()
                    } else {
                        Bytes::from(bytes.clone())
                    }))
                    .unwrap(),
                _ => respond(404, "<Error><Code>NoSuchKey</Code></Error>".into()),
            };
        }
        if method == hyper::Method::POST && params.iter().any(|(k, _)| k == "delete") {
            let text = String::from_utf8_lossy(&body);
            let mut objects = self.objects.lock().unwrap();
            for part in text.split("<Key>").skip(1) {
                if let Some((key, _)) = part.split_once("</Key>") {
                    objects.remove(key);
                }
            }
            return respond(
                200,
                format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"{NS}\"></DeleteResult>"),
            );
        }
        respond(400, "<Error><Code>InvalidRequest</Code></Error>".into())
    }
}

fn respond(status: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/xml")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}
