//! What a request asks for: the operation from its method, path and query, the body it must carry,
//! and whether its key id may ask it. Everything outside what our clients use is refused with
//! `501 NotImplemented` rather than half done.

use http::{HeaderMap, Method, Uri};

use super::error::{Code, S3Error};
use super::keys::{Principal, check_delimiter, check_key, check_prefix};
use super::sigv4::{Payload, percent_decode, query_pairs};

/// The most keys a list page or a delete holds.
pub const PAGE_MAX: u16 = 1000;
/// The largest object a single PUT may write (S3's limit), unless the caller allows more.
pub const OBJECT_MAX: u64 = 5 << 30;
/// The largest XML body (a delete of 1 000 keys of 1 024 bytes, a completion of 10 000 parts).
pub const XML_MAX: u64 = 2 << 20;
/// Part numbers of a multipart upload.
pub const PARTS_MAX: u16 = 10_000;

/// An operation and what it names. A PUT that is `only_new` (`If-None-Match: *`) writes only where
/// there is no object yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    GetObject { key: String, range: Option<Range> },
    HeadObject { key: String },
    PutObject { key: String, only_new: bool },
    DeleteObject { key: String },
    CreateMultipartUpload { key: String },
    UploadPart { key: String, upload_id: String, part: u16 },
    CompleteMultipartUpload { key: String, upload_id: String },
    AbortMultipartUpload { key: String, upload_id: String },
    ListObjectsV2(ListQuery),
    DeleteObjects,
    GetBucketVersioning,
    HeadBucket,
}

impl Operation {
    /// The key an object operation names.
    pub fn key(&self) -> Option<&str> {
        match self {
            Operation::GetObject { key, .. }
            | Operation::HeadObject { key }
            | Operation::PutObject { key, .. }
            | Operation::DeleteObject { key }
            | Operation::CreateMultipartUpload { key }
            | Operation::UploadPart { key, .. }
            | Operation::CompleteMultipartUpload { key, .. }
            | Operation::AbortMultipartUpload { key, .. } => Some(key),
            _ => None,
        }
    }
}

/// The bytes of an object that a GET asks for. `to` is the last one, `None` that of the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub from: u64,
    pub to: Option<u64>,
}

impl Range {
    /// `bytes=<from>-` and `bytes=<from>-<to>`; nothing else that a range may be.
    fn parse(text: &str) -> Option<Self> {
        let number = |text: &str| {
            let is_one = !text.is_empty() && text.len() <= 19 && text.bytes().all(|b| b.is_ascii_digit());
            is_one.then(|| text.parse::<u64>().ok()).flatten()
        };
        let (from, to) = text.strip_prefix("bytes=")?.split_once('-')?;
        let (from, to) = (number(from)?, if to.is_empty() { None } else { Some(number(to)?) });
        to.is_none_or(|to| from <= to).then_some(Self { from, to })
    }

    /// Where it begins in an object of `len` bytes, and how long it is there. `None`: behind its end.
    pub fn within(self, len: u64) -> Option<(u64, u64)> {
        let end = self.to.map_or(len, |to| len.min(to.saturating_add(1)));
        (self.from < end).then(|| (self.from, end - self.from))
    }
}

/// ListObjectsV2's parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub prefix: String,
    pub delimiter: String,
    pub start_after: String,
    /// Opaque to clients: where the last page ended.
    pub continuation_token: Option<String>,
    pub max_keys: u16,
    /// `encoding-type=url`: keys and prefixes come back percent-encoded.
    pub url_encoding: bool,
}

/// A request's bucket and operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub bucket: String,
    pub operation: Operation,
}

/// The body a request carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    None,
    /// `len` bytes as they are.
    Plain {
        len: u64,
    },
    /// `aws-chunked`: `wire_len` bytes that decode to `decoded_len`.
    Chunked {
        wire_len: u64,
        decoded_len: u64,
    },
}

impl Body {
    /// The bytes the object or part will have.
    pub fn decoded_len(&self) -> u64 {
        match self {
            Body::None => 0,
            Body::Plain { len } => *len,
            Body::Chunked { decoded_len, .. } => *decoded_len,
        }
    }
}

fn not_implemented(message: &'static str) -> S3Error {
    S3Error::new(Code::NotImplemented, message)
}

/// Query parameters a request may carry besides its operation's: the AWS SDKs' `x-id` and a
/// presigned URL's own.
fn ignored(name: &str) -> bool {
    matches!(
        name,
        "x-id"
            | "X-Amz-Algorithm"
            | "X-Amz-Credential"
            | "X-Amz-Date"
            | "X-Amz-Expires"
            | "X-Amz-SignedHeaders"
            | "X-Amz-Signature"
    )
}

/// Reads the operation from the method, the path (`/<bucket>[/<key>]`) and the query.
pub fn parse(method: &Method, uri: &Uri, headers: &HeaderMap) -> Result<Parsed, S3Error> {
    let path =
        uri.path().strip_prefix('/').ok_or_else(|| S3Error::new(Code::InvalidRequest, "the path starts with /"))?;
    let (bucket, key) = match path.split_once('/') {
        Some((bucket, key)) => (bucket, key),
        None => (path, ""),
    };
    let bucket = text(bucket)?;
    check_bucket(&bucket)?;
    let key = text(key)?;
    let mut params: Vec<(String, String)> =
        query_pairs(uri.query().unwrap_or("")).filter(|(n, _)| !ignored(n)).collect();
    params.sort();
    if params.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(S3Error::new(Code::InvalidArgument, "a parameter came twice"));
    }
    let has = |name: &str| params.iter().any(|(n, _)| n == name);
    let value = |name: &str| params.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
    let only = |names: &[&str]| params.iter().all(|(n, _)| names.contains(&n.as_str()));

    for refused in [
        "x-amz-copy-source",
        "x-amz-tagging",
        "x-amz-website-redirect-location",
        "x-amz-object-lock-mode",
        "x-amz-object-lock-retain-until-date",
        "x-amz-object-lock-legal-hold",
        "x-amz-server-side-encryption",
        "x-amz-server-side-encryption-customer-algorithm",
        "x-amz-server-side-encryption-aws-kms-key-id",
        "if-match",
        "if-modified-since",
        "if-unmodified-since",
        "x-amz-write-offset-bytes",
    ] {
        if headers.contains_key(refused) {
            return Err(not_implemented("copies, tags, locks, encryption by the server and conditions"));
        }
    }
    // The one condition our clients set: WAL-G takes the name of a base backup with it.
    let only_new = match headers.get(http::header::IF_NONE_MATCH) {
        None => false,
        Some(value) if value.as_bytes() == b"*" => true,
        Some(_) => return Err(not_implemented("the only condition is If-None-Match: *")),
    };
    let range = match headers.get(http::header::RANGE) {
        None => None,
        Some(value) => {
            let range = value.to_str().ok().and_then(Range::parse);
            Some(range.ok_or_else(|| not_implemented("the only range is bytes=<from>-<to>"))?)
        }
    };
    if headers.keys().any(|n| n.as_str().starts_with("x-amz-meta-")) {
        return Err(not_implemented("metadata of one's own is not kept"));
    }
    if let Some(class) = headers.get("x-amz-storage-class")
        && class.as_bytes() != b"STANDARD"
    {
        return Err(not_implemented("the only storage class is STANDARD"));
    }
    if let Some(acl) = headers.get("x-amz-acl")
        && acl.as_bytes() != b"private"
    {
        return Err(not_implemented("objects are private"));
    }

    let operation = if key.is_empty() {
        match *method {
            Method::GET if has("list-type") => {
                if value("list-type") != Some("2") {
                    return Err(not_implemented("only ListObjectsV2"));
                }
                Operation::ListObjectsV2(list_query(&params)?)
            }
            Method::GET if has("versioning") && only(&["versioning"]) => Operation::GetBucketVersioning,
            Method::POST if has("delete") && only(&["delete"]) => Operation::DeleteObjects,
            Method::HEAD if params.is_empty() => Operation::HeadBucket,
            Method::GET if params.is_empty() => return Err(not_implemented("only ListObjectsV2 (list-type=2)")),
            _ => return Err(not_implemented("this bucket operation")),
        }
    } else {
        check_key(&key)?;
        let upload_id = || value("uploadId").map(str::to_owned).filter(|id| upload_id_ok(id));
        match *method {
            Method::GET if params.is_empty() => Operation::GetObject { key, range },
            Method::HEAD if params.is_empty() => Operation::HeadObject { key },
            Method::PUT if params.is_empty() => Operation::PutObject { key, only_new },
            Method::DELETE if params.is_empty() => Operation::DeleteObject { key },
            Method::POST if has("uploads") && only(&["uploads"]) => Operation::CreateMultipartUpload { key },
            Method::PUT if has("uploadId") && only(&["partNumber", "uploadId"]) => {
                let part = value("partNumber")
                    .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 5)
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|p| (1..=PARTS_MAX).contains(p))
                    .ok_or_else(|| S3Error::new(Code::InvalidArgument, "partNumber is 1 to 10000"))?;
                let upload_id = upload_id().ok_or_else(no_upload)?;
                Operation::UploadPart { key, upload_id, part }
            }
            Method::POST if has("uploadId") && only(&["uploadId"]) => {
                Operation::CompleteMultipartUpload { key, upload_id: upload_id().ok_or_else(no_upload)? }
            }
            Method::DELETE if has("uploadId") && only(&["uploadId"]) => {
                Operation::AbortMultipartUpload { key, upload_id: upload_id().ok_or_else(no_upload)? }
            }
            _ => return Err(not_implemented("this object operation")),
        }
    };
    if only_new && !matches!(operation, Operation::PutObject { .. }) {
        return Err(not_implemented("only a PUT of an object has a condition"));
    }
    if range.is_some() && !matches!(operation, Operation::GetObject { .. }) {
        return Err(not_implemented("only a GET of an object has a range"));
    }
    Ok(Parsed { bucket, operation })
}

fn no_upload() -> S3Error {
    S3Error::new(Code::NoSuchUpload, "there is no such upload")
}

/// Our upload ids: 32 lowercase hex digits.
pub fn upload_id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text(raw: &str) -> Result<String, S3Error> {
    String::from_utf8(percent_decode(raw)?).map_err(|_| S3Error::new(Code::InvalidObjectName, "a key is UTF-8"))
}

/// Bucket names as S3 has them: 3 to 63 of `a-z 0-9 . -`.
fn check_bucket(bucket: &str) -> Result<(), S3Error> {
    let ok = (3..=63).contains(&bucket.len())
        && bucket.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if ok { Ok(()) } else { Err(S3Error::new(Code::NoSuchBucket, "there is no such bucket")) }
}

fn list_query(params: &[(String, String)]) -> Result<ListQuery, S3Error> {
    let mut query = ListQuery { max_keys: PAGE_MAX, ..ListQuery::default() };
    for (name, value) in params {
        match name.as_str() {
            "list-type" | "fetch-owner" => {}
            "prefix" => query.prefix.clone_from(value),
            "delimiter" => query.delimiter.clone_from(value),
            "start-after" => query.start_after.clone_from(value),
            "continuation-token" => query.continuation_token = Some(value.clone()),
            "max-keys" => {
                // S3 takes larger numbers and answers with at most 1 000.
                let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
                query.max_keys = match value.parse::<u64>() {
                    Ok(n) if digits => u16::try_from(n.min(u64::from(PAGE_MAX))).unwrap_or(PAGE_MAX),
                    _ => return Err(S3Error::new(Code::InvalidArgument, "max-keys is a number")),
                };
            }
            "encoding-type" => {
                if value != "url" {
                    return Err(S3Error::new(Code::InvalidArgument, "encoding-type is url"));
                }
                query.url_encoding = true;
            }
            _ => return Err(not_implemented("this list parameter")),
        }
    }
    check_prefix(&query.prefix)?;
    check_prefix(&query.start_after)?;
    check_delimiter(&query.delimiter)?;
    Ok(query)
}

/// The body the request must carry, from its length headers and how the signature covers it.
/// `object_max` is the largest object or part this request may write.
pub fn body(operation: &Operation, headers: &HeaderMap, payload: Payload, object_max: u64) -> Result<Body, S3Error> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return Err(S3Error::new(Code::MissingContentLength, "a body comes with its length"));
    }
    let number = |name: &str| -> Result<Option<u64>, S3Error> {
        let Some(value) = headers.get(name) else { return Ok(None) };
        let text = value.to_str().unwrap_or("");
        if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(S3Error::new(Code::InvalidArgument, "a length is a number"));
        }
        text.parse().map(Some).map_err(|_| S3Error::new(Code::InvalidArgument, "a length is a number"))
    };
    let length = number("content-length")?;
    let chunked = headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("?").split(','))
        .map(str::trim)
        .try_fold(false, |seen, coding| match coding {
            "aws-chunked" => Ok(true),
            "" => Ok(seen),
            _ => Err(not_implemented("the only content encoding is aws-chunked")),
        })?;
    let streaming = matches!(payload, Payload::StreamingSigned | Payload::StreamingUnsignedTrailer);
    if streaming != chunked {
        return Err(S3Error::new(Code::InvalidRequest, "a streaming payload is aws-chunked, and only it"));
    }
    let carries = matches!(
        operation,
        Operation::PutObject { .. }
            | Operation::UploadPart { .. }
            | Operation::CompleteMultipartUpload { .. }
            | Operation::DeleteObjects
    );
    let body = match (length, streaming) {
        (None, _) if carries => return Err(S3Error::new(Code::MissingContentLength, "a body comes with its length")),
        (None | Some(0), false) => Body::None,
        (Some(len), false) => Body::Plain { len },
        (Some(wire_len), true) => {
            let decoded_len = number("x-amz-decoded-content-length")?
                .ok_or_else(|| S3Error::new(Code::MissingContentLength, "x-amz-decoded-content-length is needed"))?;
            if decoded_len > wire_len {
                return Err(S3Error::new(Code::InvalidRequest, "the decoded body is longer than the body"));
            }
            Body::Chunked { wire_len, decoded_len }
        }
        (None, true) => return Err(S3Error::new(Code::MissingContentLength, "a body comes with its length")),
    };
    let limit = match operation {
        Operation::PutObject { .. } | Operation::UploadPart { .. } => object_max,
        Operation::CompleteMultipartUpload { .. } | Operation::DeleteObjects => XML_MAX,
        _ => 0,
    };
    if body.decoded_len() > limit {
        let code = if carries { Code::EntityTooLarge } else { Code::InvalidRequest };
        return Err(S3Error::new(code, "the body is longer than this request may carry"));
    }
    if matches!(operation, Operation::DeleteObjects) && !headers.contains_key("content-md5") && !has_checksum(headers) {
        return Err(S3Error::new(Code::InvalidRequest, "a delete carries Content-MD5 or a checksum"));
    }
    Ok(body)
}

fn has_checksum(headers: &HeaderMap) -> bool {
    headers.keys().any(|n| {
        let n = n.as_str();
        n.starts_with("x-amz-checksum-") && n != "x-amz-checksum-mode" && n != "x-amz-checksum-algorithm"
    }) || headers.contains_key("x-amz-trailer")
}

/// Whether `principal` may ask this: a database only inside its own prefix. The keys of a
/// DeleteObjects body are checked one by one when they are read.
pub fn authorize(principal: &Principal, operation: &Operation) -> Result<(), S3Error> {
    let allowed = match operation {
        Operation::ListObjectsV2(query) => {
            principal.may_read(&query.prefix)
                && (query.start_after.is_empty() || principal.may_read(&query.start_after))
        }
        Operation::GetObject { key, .. } | Operation::HeadObject { key } => principal.may_read(key),
        Operation::DeleteObjects | Operation::GetBucketVersioning | Operation::HeadBucket => true,
        other => other.key().is_some_and(|key| principal.may_write(key)),
    };
    if allowed { Ok(()) } else { Err(S3Error::new(Code::AccessDenied, "this key id does not reach there")) }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    const DB: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (n, v) in pairs {
            map.append(http::HeaderName::from_bytes(n.as_bytes()).unwrap(), v.parse().unwrap());
        }
        map
    }

    fn op(method: &str, target: &str) -> Result<Operation, S3Error> {
        op_with(method, target, &[])
    }

    fn op_with(method: &str, target: &str, pairs: &[(&str, &str)]) -> Result<Operation, S3Error> {
        let parsed = parse(&method.parse().unwrap(), &target.parse().unwrap(), &headers(pairs))?;
        assert_eq!(parsed.bucket, "oxarium-backups");
        Ok(parsed.operation)
    }

    fn code(result: Result<Operation, S3Error>) -> Code {
        result.unwrap_err().code
    }

    #[test]
    fn what_our_clients_ask() {
        let key = format!("databases/{DB}/wal_005/000000010000000000000003.lz4");
        let at = |q: &str| format!("/oxarium-backups/{key}{q}");
        let get = |range| Ok(Operation::GetObject { key: key.clone(), range });
        assert_eq!(op("GET", &at("?x-id=GetObject")), get(None));
        let part = |range: &str| op_with("GET", &at(""), &[("range", range)]);
        assert_eq!(part("bytes=7-7"), get(Some(Range { from: 7, to: Some(7) })));
        assert_eq!(part("bytes=0-"), get(Some(Range { from: 0, to: None })));
        assert_eq!(op("HEAD", &at("")), Ok(Operation::HeadObject { key: key.clone() }));
        let put = |only_new| Ok(Operation::PutObject { key: key.clone(), only_new });
        assert_eq!(op("PUT", &at("?x-id=PutObject")), put(false));
        assert_eq!(op_with("PUT", &at("?x-id=PutObject"), &[("if-none-match", "*")]), put(true));
        assert_eq!(op("DELETE", &at("")), Ok(Operation::DeleteObject { key: key.clone() }));
        assert_eq!(op("POST", &at("?uploads=")), Ok(Operation::CreateMultipartUpload { key: key.clone() }));
        let id = "71774f2e4d70456a91df81a6e1e0d6f9";
        assert_eq!(
            op("PUT", &at(&format!("?partNumber=3&uploadId={id}&x-id=UploadPart"))),
            Ok(Operation::UploadPart { key: key.clone(), upload_id: id.to_owned(), part: 3 })
        );
        assert_eq!(
            op("POST", &at(&format!("?uploadId={id}"))),
            Ok(Operation::CompleteMultipartUpload { key: key.clone(), upload_id: id.to_owned() })
        );
        assert_eq!(
            op("DELETE", &at(&format!("?uploadId={id}"))),
            Ok(Operation::AbortMultipartUpload { key: key.clone(), upload_id: id.to_owned() })
        );
        // A presigned URL's parameters belong to its signature.
        let presigned = "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=c&X-Amz-Date=d&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=s";
        assert_eq!(op("PUT", &at(presigned)), put(false));
        assert_eq!(op("GET", "/oxarium-backups?versioning="), Ok(Operation::GetBucketVersioning));
        assert_eq!(op("POST", "/oxarium-backups?delete="), Ok(Operation::DeleteObjects));
        assert_eq!(op("POST", "/oxarium-backups/?delete"), Ok(Operation::DeleteObjects));
        assert_eq!(op("HEAD", "/oxarium-backups"), Ok(Operation::HeadBucket));
        let list = op(
            "GET",
            &format!("/oxarium-backups?delimiter=%2F&list-type=2&prefix=databases%2F{DB}%2Fbasebackups_005%2F"),
        );
        assert_eq!(
            list,
            Ok(Operation::ListObjectsV2(ListQuery {
                prefix: format!("databases/{DB}/basebackups_005/"),
                delimiter: "/".to_owned(),
                max_keys: 1000,
                ..ListQuery::default()
            }))
        );
        let list = op(
            "GET",
            "/oxarium-backups?list-type=2&encoding-type=url&max-keys=5000&continuation-token=abc&start-after=a%2Fb&fetch-owner=false",
        );
        let Ok(Operation::ListObjectsV2(q)) = list.clone() else { panic!("{list:?}") };
        assert!(q.url_encoding);
        assert_eq!((q.max_keys, q.continuation_token.as_deref(), q.start_after.as_str()), (1000, Some("abc"), "a/b"));
    }

    #[test]
    fn everything_else_is_refused() {
        let key = "/oxarium-backups/a/b";
        assert_eq!(code(op("GET", "/oxarium-backups")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=1")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?versions")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?location")), Code::NotImplemented);
        assert_eq!(code(op("PUT", "/oxarium-backups")), Code::NotImplemented);
        assert_eq!(code(op("DELETE", "/oxarium-backups")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=2&marker=x")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=2&delimiter=%7C")), Code::NotImplemented);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=2&encoding-type=xml")), Code::InvalidArgument);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=2&max-keys=-1")), Code::InvalidArgument);
        assert_eq!(code(op("GET", "/oxarium-backups?list-type=2&prefix=..%2F")), Code::InvalidArgument);
        for q in [
            "?acl",
            "?tagging",
            "?versionId=1",
            "?response-content-type=x",
            "?uploadId=71774f2e4d70456a91df81a6e1e0d6f9",
            "?attributes",
        ] {
            assert_eq!(code(op("GET", &format!("{key}{q}"))), Code::NotImplemented, "{q}");
        }
        assert_eq!(code(op("PUT", &format!("{key}?partNumber=1"))), Code::NotImplemented);
        assert_eq!(
            code(op("PUT", &format!("{key}?partNumber=0&uploadId=71774f2e4d70456a91df81a6e1e0d6f9"))),
            Code::InvalidArgument
        );
        assert_eq!(
            code(op("PUT", &format!("{key}?partNumber=10001&uploadId=71774f2e4d70456a91df81a6e1e0d6f9"))),
            Code::InvalidArgument
        );
        assert_eq!(code(op("PUT", &format!("{key}?partNumber=1&uploadId=..%2F..%2Fx"))), Code::NoSuchUpload);
        assert_eq!(code(op("POST", &format!("{key}?uploadId=71774F2E4D70456A91DF81A6E1E0D6F9"))), Code::NoSuchUpload);
        assert_eq!(code(op("POST", &format!("{key}?uploads&uploads"))), Code::InvalidArgument);
        assert_eq!(code(op("GET", "/oxarium-backups/a//b")), Code::InvalidObjectName);
        assert_eq!(code(op("GET", "/oxarium-backups/a/%2E%2E/b")), Code::InvalidObjectName);
        assert_eq!(code(op("GET", "/oxarium-backups/a/%FF")), Code::InvalidObjectName);
        assert_eq!(
            parse(&Method::GET, &"/a%2Fb/k".parse().unwrap(), &HeaderMap::new()).unwrap_err().code,
            Code::NoSuchBucket
        );
        assert_eq!(
            parse(&Method::GET, &"/AB/k".parse().unwrap(), &HeaderMap::new()).unwrap_err().code,
            Code::NoSuchBucket
        );
        for header in [
            ("x-amz-copy-source", "/oxarium-backups/c"),
            ("range", "bytes=0-9"),
            ("if-match", "\"9b2c\""),
            ("if-none-match", "\"9b2c\""),
            ("x-amz-server-side-encryption", "AES256"),
            ("x-amz-meta-owner", "me"),
            ("x-amz-storage-class", "GLACIER"),
            ("x-amz-acl", "public-read"),
            ("x-amz-tagging", "a=b"),
        ] {
            assert_eq!(code(op_with("PUT", key, &[header])), Code::NotImplemented, "{header:?}");
        }
        assert!(op_with("PUT", key, &[("x-amz-storage-class", "STANDARD"), ("x-amz-acl", "private")]).is_ok());
        for range in ["bytes=-5", "bytes=3-2", "bytes=0-1,3-4", "bytes=+1-2", "bytes=1", "lines=1-2", "bytes=-", ""] {
            assert_eq!(code(op_with("GET", key, &[("range", range)])), Code::NotImplemented, "{range}");
        }
        assert_eq!(code(op_with("HEAD", key, &[("range", "bytes=0-1")])), Code::NotImplemented);
        // "Only where there is none" is for a PUT of an object, not for a read, a part or a list.
        let part = format!("{key}?partNumber=1&uploadId=71774f2e4d70456a91df81a6e1e0d6f9");
        for (method, target) in [("GET", key), ("DELETE", key), ("PUT", part.as_str()), ("HEAD", "/oxarium-backups")] {
            assert!(op(method, target).is_ok(), "{method} {target}");
            assert_eq!(code(op_with(method, target, &[("if-none-match", "*")])), Code::NotImplemented, "{method}");
        }
    }

    #[test]
    fn a_range_ends_with_its_object() {
        let within = |from, to, len| Range { from, to }.within(len);
        assert_eq!(within(0, None, 10), Some((0, 10)));
        assert_eq!(within(4, Some(9), 10), Some((4, 6)));
        assert_eq!(within(4, Some(u64::MAX), 10), Some((4, 6)));
        assert_eq!(within(9, Some(9), 10), Some((9, 1)));
        assert_eq!((within(10, None, 10), within(0, None, 0), within(0, Some(5), 0)), (None, None, None));
    }

    fn body_of(operation: &Operation, pairs: &[(&str, &str)], payload: Payload) -> Result<Body, Code> {
        body(operation, &headers(pairs), payload, OBJECT_MAX).map_err(|e| e.code)
    }

    #[test]
    fn bodies_come_with_their_length() {
        let put = Operation::PutObject { key: "a".to_owned(), only_new: false };
        let get = Operation::GetObject { key: "a".to_owned(), range: None };
        let sha = Payload::Sha256([0; 32]);
        assert_eq!(body_of(&put, &[("content-length", "4194")], sha), Ok(Body::Plain { len: 4194 }));
        assert_eq!(body_of(&put, &[("content-length", "0")], sha), Ok(Body::None));
        assert_eq!(body_of(&put, &[], sha), Err(Code::MissingContentLength));
        assert_eq!(body_of(&put, &[("transfer-encoding", "chunked")], sha), Err(Code::MissingContentLength));
        assert_eq!(body_of(&put, &[("content-length", "+5")], sha), Err(Code::InvalidArgument));
        assert_eq!(body_of(&put, &[("content-length", "5368709121")], sha), Err(Code::EntityTooLarge));
        assert_eq!(body_of(&get, &[], sha), Ok(Body::None));
        assert_eq!(body_of(&get, &[("content-length", "3")], sha), Err(Code::InvalidRequest));
        // WAL-G over https.
        let trailed =
            [("content-length", "4238"), ("content-encoding", "aws-chunked"), ("x-amz-decoded-content-length", "4194")];
        assert_eq!(
            body_of(&put, &trailed, Payload::StreamingUnsignedTrailer),
            Ok(Body::Chunked { wire_len: 4238, decoded_len: 4194 })
        );
        assert_eq!(body_of(&put, &trailed, sha), Err(Code::InvalidRequest));
        assert_eq!(body_of(&put, &trailed[..2], Payload::StreamingSigned), Err(Code::MissingContentLength));
        assert_eq!(body_of(&put, &[("content-length", "5")], Payload::StreamingSigned), Err(Code::InvalidRequest));
        let gzip = [("content-length", "5"), ("content-encoding", "gzip")];
        assert_eq!(body_of(&put, &gzip, sha), Err(Code::NotImplemented));
        let shorter =
            [("content-length", "5"), ("content-encoding", "aws-chunked"), ("x-amz-decoded-content-length", "6")];
        assert_eq!(body_of(&put, &shorter, Payload::StreamingSigned), Err(Code::InvalidRequest));
        // A delete says what its body hashes to, and is small.
        let delete = Operation::DeleteObjects;
        assert_eq!(body_of(&delete, &[("content-length", "176")], sha), Err(Code::InvalidRequest));
        let md5 = [("content-length", "176"), ("content-md5", "x")];
        assert_eq!(body_of(&delete, &md5, sha), Ok(Body::Plain { len: 176 }));
        let large = [("content-length", "2097153"), ("content-md5", "x")];
        assert_eq!(body_of(&delete, &large, sha), Err(Code::EntityTooLarge));
    }

    #[test]
    fn a_database_asks_only_inside_its_prefix() {
        let db = Principal::Database(Uuid::parse_str(DB).unwrap());
        let get = |key: String| Operation::GetObject { key, range: None };
        let mine = |key: &str| get(format!("databases/{DB}/{key}"));
        assert_eq!(authorize(&db, &mine("wal_005/x")), Ok(()));
        assert_eq!(authorize(&db, &get("platform/dump".to_owned())).unwrap_err().code, Code::AccessDenied);
        let list = |prefix: &str, start_after: &str| {
            Operation::ListObjectsV2(ListQuery {
                prefix: prefix.to_owned(),
                start_after: start_after.to_owned(),
                ..ListQuery::default()
            })
        };
        assert_eq!(authorize(&db, &list(&format!("databases/{DB}/"), "")), Ok(()));
        assert!(authorize(&db, &list("databases/", "")).is_err());
        assert!(authorize(&db, &list("", "")).is_err());
        assert!(authorize(&db, &list(&format!("databases/{DB}/"), "platform/z")).is_err());
        assert_eq!(authorize(&db, &Operation::GetBucketVersioning), Ok(()));
        assert_eq!(authorize(&Principal::Control, &list("", "")), Ok(()));
    }

    #[test]
    fn a_source_is_read_and_never_changed() {
        const SOURCE: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e90";
        let (id, from) = (Uuid::parse_str(DB).unwrap(), Uuid::parse_str(SOURCE).unwrap());
        let db = Principal::Restored { id, from };
        let key = || format!("databases/{SOURCE}/basebackups_005/x");
        let list = ListQuery { prefix: format!("databases/{SOURCE}/"), ..ListQuery::default() };
        for read in [
            Operation::GetObject { key: key(), range: None },
            Operation::HeadObject { key: key() },
            Operation::ListObjectsV2(list),
        ] {
            assert_eq!(authorize(&db, &read), Ok(()), "{read:?}");
        }
        let upload_id = "0".repeat(32);
        for write in [
            Operation::PutObject { key: key(), only_new: false },
            Operation::DeleteObject { key: key() },
            Operation::CreateMultipartUpload { key: key() },
            Operation::UploadPart { key: key(), upload_id: upload_id.clone(), part: 1 },
            Operation::CompleteMultipartUpload { key: key(), upload_id: upload_id.clone() },
            Operation::AbortMultipartUpload { key: key(), upload_id },
        ] {
            assert_eq!(authorize(&db, &write).unwrap_err().code, Code::AccessDenied, "{write:?}");
        }
    }
}
