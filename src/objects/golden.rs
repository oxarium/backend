//! Requests of our real clients, checked whole: signature, operation, scope, body and checksums.
//!
//! `golden/walg-http.jsonl` and `golden/walg-https.jsonl` are WAL-G v3.0.10 (aws-sdk-go-v2), recorded
//! byte for byte against a recorder on 127.0.0.1, over http (payload SHA-256 + `x-amz-checksum-crc32`)
//! and https (`aws-chunked`, `STREAMING-UNSIGNED-PAYLOAD-TRAILER`): `wal-push` of one segment (the 8
//! probing GETs, then the PUT), `wal-fetch`, `st put` of 11 MiB in 5 MiB parts (multipart), `backup-list`
//! (versioning, list) and `st rm` (DeleteObjects). Bodies over 64 KiB (the parts) were not kept: their
//! headers are still checked. The key id is a database's, its secret derived from [`ROOT`]; the
//! libsodium key was a test key too. A WAL-G upgrade that changes the wire fails here.
//!
//! The backend's presigned URLs (rusty-s3, the same that signs them in production) are made here.

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;
use uuid::Uuid;

use super::checksum::{Hasher, Wanted};
use super::chunked::{Decoder, Mode};
use super::error::Code;
use super::keys::{CONTROL_ID, Principal, Root};
use super::request::{self, Body, OBJECT_MAX, Operation};
use super::sigv4::{self, Payload};
use super::xml;

pub(super) const ROOT: &[u8; 32] = b"oxarium-storage-golden-root-0000";
pub(super) const DB: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f";

pub(super) struct Recorded {
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
    pub(super) body_len: u64,
    pub(super) body: Option<Vec<u8>>,
}

pub(super) fn recorded(text: &str) -> Vec<Recorded> {
    text.lines()
        .map(|line| {
            let r: Value = serde_json::from_str(line).unwrap();
            let mut headers = HeaderMap::new();
            for pair in r["headers"].as_array().unwrap() {
                let name = HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap();
                headers.append(name, HeaderValue::from_str(pair[1].as_str().unwrap()).unwrap());
            }
            Recorded {
                method: r["method"].as_str().unwrap().parse().unwrap(),
                uri: r["target"].as_str().unwrap().parse().unwrap(),
                headers,
                body_len: r["body_len"].as_u64().unwrap(),
                body: r["body_b64"].as_str().map(|b| data_encoding::BASE64.decode(b.as_bytes()).unwrap()),
            }
        })
        .collect()
}

pub(super) fn time_of(headers: &HeaderMap) -> i64 {
    sigv4::parse_amz_date(headers["x-amz-date"].to_str().unwrap()).unwrap()
}

/// Everything a request goes through before it would touch the disk; the body checked if kept.
fn check(r: &Recorded, root: &Root) -> Result<Operation, Code> {
    let now = time_of(&r.headers);
    let verified = sigv4::verify(root, &r.method, &r.uri, &r.headers, now).map_err(|e| e.code)?;
    assert_eq!(verified.principal, Principal::Database(Uuid::parse_str(DB).unwrap()));
    let parsed = request::parse(&r.method, &r.uri, &r.headers).map_err(|e| e.code)?;
    assert_eq!(parsed.bucket, "oxarium-backups");
    request::authorize(&verified.principal, &parsed.operation).map_err(|e| e.code)?;
    let body = request::body(&parsed.operation, &r.headers, verified.payload, OBJECT_MAX).map_err(|e| e.code)?;
    let wire = match body {
        Body::None => 0,
        Body::Plain { len } => len,
        Body::Chunked { wire_len, .. } => wire_len,
    };
    assert_eq!(wire, r.body_len);
    let Some(bytes) = &r.body else { return Ok(parsed.operation) };
    let wanted = Wanted::from_headers(&r.headers).map_err(|e| e.code)?;
    let algorithm = wanted.checksum.as_ref().map(|c| c.algorithm).or(wanted.trailer);
    let mut hasher = Hasher::new(algorithm, wanted.md5.is_some());
    let trailer = match body {
        Body::Chunked { decoded_len, .. } => {
            let mode = match verified.payload {
                Payload::StreamingSigned => Mode::Signed(verified.chunks.clone()),
                _ => Mode::UnsignedTrailer(wanted.trailer),
            };
            let mut decoder = Decoder::new(mode, decoded_len);
            decoder
                .feed(bytes, &mut |data| {
                    hasher.update(data);
                    Ok(())
                })
                .map_err(|e| e.code)?;
            decoder.finish().map_err(|e| e.code)?
        }
        _ => {
            hasher.update(bytes);
            None
        }
    };
    let sums = hasher.finish(false);
    let signed = match verified.payload {
        Payload::Sha256(hash) => Some(hash),
        _ => None,
    };
    sums.check(&wanted, trailer.as_ref(), signed.as_ref()).map_err(|e| e.code)?;
    match &parsed.operation {
        Operation::DeleteObjects => {
            let delete = xml::parse_delete(bytes).map_err(|e| e.code)?;
            assert!(delete.keys.iter().all(|k| verified.principal.may_write(k)));
        }
        Operation::CompleteMultipartUpload { .. } => {
            assert_eq!(xml::parse_complete(bytes).map_err(|e| e.code)?.len(), 3);
        }
        _ => {}
    }
    Ok(parsed.operation)
}

fn kind(op: &Operation) -> &'static str {
    match op {
        Operation::GetObject { .. } => "get",
        Operation::HeadObject { .. } => "head",
        Operation::PutObject { .. } => "put",
        Operation::DeleteObject { .. } => "delete",
        Operation::CreateMultipartUpload { .. } => "create",
        Operation::UploadPart { .. } => "part",
        Operation::CompleteMultipartUpload { .. } => "complete",
        Operation::AbortMultipartUpload { .. } => "abort",
        Operation::ListObjectsV2(_) => "list",
        Operation::DeleteObjects => "delete-objects",
        Operation::GetBucketVersioning => "versioning",
        Operation::HeadBucket => "head-bucket",
    }
}

/// What WAL-G did, in order, in both recordings.
const WALG: [&str; 21] = [
    "get",
    "get",
    "get",
    "get",
    "get",
    "get",
    "get",
    "get",
    "put", // wal-push: 8 probes, then the segment
    "head",
    "get", // wal-fetch
    "head",
    "create",
    "part",
    "part",
    "part",
    "complete", // st put, 11 MiB in 5 MiB parts
    "versioning",
    "list", // backup-list
    "list",
    "delete-objects", // st rm
];

#[test]
fn walg_over_http_and_https() {
    let root = Root::new(*ROOT);
    for text in [include_str!("golden/walg-http.jsonl"), include_str!("golden/walg-https.jsonl")] {
        let requests = recorded(text);
        let kinds: Vec<&str> = requests.iter().map(|r| check(r, &root).map(|op| kind(&op)).unwrap()).collect();
        assert_eq!(kinds, WALG);
    }
}

#[test]
fn a_recorded_request_changed_is_refused() {
    let root = Root::new(*ROOT);
    for (text, body_code) in [
        (include_str!("golden/walg-http.jsonl"), Code::XAmzContentSHA256Mismatch),
        (include_str!("golden/walg-https.jsonl"), Code::BadDigest),
    ] {
        let mut requests = recorded(text);
        // The segment's PUT, one byte of its body changed: over http the signed hash, over https the
        // trailer's CRC32 finds it (in the https body, byte 100 is inside the first chunk's data).
        let put = &mut requests[8];
        put.body.as_mut().unwrap()[100] ^= 1;
        assert_eq!(check(put, &root).unwrap_err(), body_code);
        // Another root: no key it derives is WAL-G's.
        assert_eq!(check(&requests[0], &Root::new([0; 32])).unwrap_err(), Code::SignatureDoesNotMatch);
        // Replayed an hour later.
        let first = &requests[0];
        let later = sigv4::verify(&root, &first.method, &first.uri, &first.headers, time_of(&first.headers) + 3600);
        assert_eq!(later.unwrap_err().code, Code::RequestTimeTooSkewed);
    }
}

/// The backend's presigned URLs as rusty-s3 makes them, sent as its HTTP client sends them.
fn presigned(url: &url::Url, method: Method, extra: &[(&str, &str)]) -> (Method, Uri, HeaderMap) {
    let mut headers = HeaderMap::new();
    let host = format!("{}:{}", url.host_str().unwrap(), url.port().unwrap());
    headers.insert(http::header::HOST, HeaderValue::from_str(&host).unwrap());
    for (n, v) in extra {
        headers.insert(HeaderName::from_bytes(n.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
    }
    (method, url[url::Position::BeforePath..].parse().unwrap(), headers)
}

#[test]
fn the_backends_presigned_urls() {
    use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
    use std::time::Duration;

    let root = Root::new(*ROOT);
    let endpoint: url::Url = "http://10.96.0.1:3900".parse().unwrap();
    let bucket = Bucket::new(endpoint, UrlStyle::Path, "oxarium-backups", "garage").unwrap();
    let credentials = Credentials::new(CONTROL_ID, root.secret_for(CONTROL_ID));
    let valid = Duration::from_secs(300);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let run = |(method, uri, headers): (Method, Uri, HeaderMap)| {
        let verified = sigv4::verify(&root, &method, &uri, &headers, now).map_err(|e| e.code)?;
        assert_eq!((verified.principal, verified.payload), (Principal::Control, Payload::Unsigned));
        let parsed = request::parse(&method, &uri, &headers).map_err(|e| e.code)?;
        request::authorize(&verified.principal, &parsed.operation).map_err(|e| e.code)?;
        request::body(&parsed.operation, &headers, verified.payload, OBJECT_MAX).map_err(|e| e.code)?;
        Ok::<_, Code>(parsed.operation)
    };

    // A log chunk's upload: the length is signed, so the URL takes no other.
    let key = "logs/2026/12/24/0190f0e0.ndjson.zst";
    let mut put = bucket.put_object(Some(&credentials), key);
    put.headers_mut().insert("content-length", "4096");
    let url = put.sign(valid);
    assert_eq!(
        run(presigned(&url, Method::PUT, &[("content-length", "4096")])),
        Ok(Operation::PutObject { key: key.to_owned(), only_new: false })
    );
    assert_eq!(run(presigned(&url, Method::PUT, &[("content-length", "4097")])), Err(Code::SignatureDoesNotMatch));
    // A download, a size, a list page and a delete of many keys.
    let get = bucket.get_object(Some(&credentials), key).sign(valid);
    assert_eq!(run(presigned(&get, Method::GET, &[])), Ok(Operation::GetObject { key: key.to_owned(), range: None }));
    assert_eq!(run(presigned(&get, Method::DELETE, &[])), Err(Code::SignatureDoesNotMatch));
    let head = bucket.head_object(Some(&credentials), key).sign(valid);
    assert_eq!(run(presigned(&head, Method::HEAD, &[])), Ok(Operation::HeadObject { key: key.to_owned() }));
    let prefix = format!("databases/{DB}/");
    let mut list = bucket.list_objects_v2(Some(&credentials));
    list.with_prefix(&prefix);
    list.with_max_keys(1000);
    list.with_continuation_token("abc");
    let listed = run(presigned(&list.sign(valid), Method::GET, &[]));
    let Ok(Operation::ListObjectsV2(query)) = listed else { panic!("{listed:?}") };
    assert_eq!((query.prefix.as_str(), query.max_keys), (prefix.as_str(), 1000));
    let ids: Vec<_> =
        ["a/1", "a/2"].into_iter().map(|k| rusty_s3::actions::ObjectIdentifier::new(k.to_owned())).collect();
    let mut delete = bucket.delete_objects(Some(&credentials), ids.iter());
    delete.set_quiet(true);
    let url = delete.sign(valid);
    let (body, md5) = delete.body_with_md5();
    let length = body.len().to_string();
    let sent = presigned(&url, Method::POST, &[("content-md5", md5.as_str()), ("content-length", length.as_str())]);
    assert_eq!(run(sent.clone()), Ok(Operation::DeleteObjects));
    let wanted = Wanted::from_headers(&sent.2).unwrap();
    let mut hasher = Hasher::new(None, wanted.md5.is_some());
    hasher.update(body.as_bytes());
    assert_eq!(hasher.finish(false).check(&wanted, None, None), Ok(()));
    assert_eq!(xml::parse_delete(body.as_bytes()).unwrap().keys, ["a/1", "a/2"]);
}
