//! AWS Signature Version 4, checked the way S3 checks it: the `Authorization` header and
//! presigned query parameters, with the payload hash, signed chunks and trailers left to the body.
//!
//! What is signed is rebuilt from the request as it came (path segments decoded and encoded
//! again, query sorted, the signed headers trimmed), so a client's own spelling of an escape
//! does not matter. Signatures are compared in constant time, and a key id that is not ours costs
//! the same work as a wrong signature.

use std::ops::Range;

use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, Method, Uri};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::error::{Code, S3Error};
use super::keys::{Principal, Root};

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// SHA-256 of nothing: the payload hash of a request without a body.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
pub const STREAMING_SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
pub const STREAMING_UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
/// How far a request's time may be from ours.
pub const SKEW_SECS: i64 = 15 * 60;
/// The longest a presigned URL may be valid (S3's own limit).
pub const PRESIGN_MAX_SECS: i64 = 7 * 24 * 60 * 60;

/// How the body is covered by the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payload {
    /// The SHA-256 of the whole body; it is checked while the body comes in.
    Sha256([u8; 32]),
    /// Not covered: presigned URLs only (the backend's, for logs, sources and dumps).
    Unsigned,
    /// `aws-chunked`, every chunk signed (the AWS SDKs over http with a seed signature).
    StreamingSigned,
    /// `aws-chunked`, chunks unsigned, a checksum in the trailer (the AWS SDKs over https).
    StreamingUnsignedTrailer,
}

/// A request whose signature is right.
#[derive(Clone, Debug)]
pub struct Verified {
    pub principal: Principal,
    pub payload: Payload,
    /// Signs the chunks of a `StreamingSigned` body.
    pub chunks: ChunkSigner,
}

/// What a chunk's signature is computed from: the signing key, the request's time and scope, and
/// the signature before it (the seed signature for the first chunk).
#[derive(Clone)]
pub struct ChunkSigner {
    signing_key: [u8; 32],
    amz_date: String,
    scope: String,
    pub seed: [u8; 32],
}

impl std::fmt::Debug for ChunkSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkSigner").field("scope", &self.scope).finish_non_exhaustive()
    }
}

impl ChunkSigner {
    /// For a signing key (see [`signing_key`]), the request's time and scope, and its signature.
    pub fn new(signing_key: [u8; 32], amz_date: &str, scope: &str, seed: [u8; 32]) -> Self {
        Self { signing_key, amz_date: amz_date.to_owned(), scope: scope.to_owned(), seed }
    }

    /// The signature a chunk with this SHA-256 must carry after `previous`.
    pub fn sign(&self, previous: &[u8; 32], chunk_sha256: &[u8; 32]) -> [u8; 32] {
        let mut text = String::with_capacity(320);
        text.push_str("AWS4-HMAC-SHA256-PAYLOAD\n");
        text.push_str(&self.amz_date);
        text.push('\n');
        text.push_str(&self.scope);
        text.push('\n');
        text.push_str(&hex(previous));
        text.push('\n');
        text.push_str(EMPTY_SHA256);
        text.push('\n');
        text.push_str(&hex(chunk_sha256));
        hmac_sha256(&self.signing_key, &[text.as_bytes()])
    }
}

/// HMAC-SHA256 over the parts, one after the other.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // HMAC takes a key of any length, so this always holds.
    if let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        for part in parts {
            mac.update(part);
        }
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

pub fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// 64 lowercase hex digits.
fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    data_encoding::HEXLOWER.decode_mut(text.as_bytes(), &mut out).ok()?;
    Some(out)
}

/// Checks the request's signature with the secrets derived from `root`, at `now` (Unix seconds).
pub fn verify(root: &Root, method: &Method, uri: &Uri, headers: &HeaderMap, now: i64) -> Result<Verified, S3Error> {
    verify_with(&|id| (root.secret_for(id), Principal::from_key_id(id)), method, uri, headers, now)
}

/// [`verify`] with another source of secrets: a key id gives its secret and whom it names
/// (`None` for an id that is not ours, with a secret nobody holds).
pub fn verify_with(
    secrets: &dyn Fn(&str) -> (String, Option<Principal>),
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    now: i64,
) -> Result<Verified, S3Error> {
    let query = uri.query().unwrap_or("");
    let in_query = query_has(query, "X-Amz-Algorithm") || query_has(query, "X-Amz-Signature");
    let auth = match (headers.get(http::header::AUTHORIZATION), in_query) {
        (Some(_), true) => return Err(S3Error::new(Code::InvalidArgument, "one way of signing at a time")),
        (Some(value), false) => header_auth(value.as_bytes(), headers, now)?,
        (None, true) => query_auth(query, now)?,
        (None, false) => return Err(S3Error::new(Code::AccessDenied, "anonymous requests are refused")),
    };
    if headers.contains_key("x-amz-security-token") || query_has(query, "X-Amz-Security-Token") {
        return Err(S3Error::new(Code::InvalidArgument, "there are no session tokens here"));
    }
    // As S3: an `x-amz-*` header the signature does not cover is refused, not taken.
    if headers
        .keys()
        .any(|name| name.as_str().starts_with("x-amz-") && !auth.signed_headers.iter().any(|h| h == name.as_str()))
    {
        return Err(S3Error::new(Code::AccessDenied, "every x-amz- header must be signed"));
    }

    let canonical = canonical_request(method, uri, headers, &auth)?;
    let scope = format!("{}/{}/s3/aws4_request", auth.date, auth.region);
    let to_sign = format!("{ALGORITHM}\n{}\n{scope}\n{}", auth.amz_date, hex(&sha256(&canonical)));
    let (secret, principal) = secrets(&auth.key_id);
    let signing_key = signing_key(&secret, &auth.date, &auth.region);
    let expected = hmac_sha256(&signing_key, &[to_sign.as_bytes()]);
    let matches: bool = expected.ct_eq(&auth.signature).into();
    let Some(principal) = principal else {
        return Err(S3Error::new(Code::InvalidAccessKeyId, "the key id is not one of ours"));
    };
    if !matches {
        return Err(S3Error::new(Code::SignatureDoesNotMatch, "the signature does not match"));
    }
    Ok(Verified {
        principal,
        payload: auth.payload,
        chunks: ChunkSigner { signing_key, amz_date: auth.amz_date, scope, seed: auth.signature },
    })
}

/// `kSigning` of SigV4: the secret narrowed to a day, a region and S3.
pub fn signing_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_sha256(k_secret.as_bytes(), &[date.as_bytes()]);
    let k_region = hmac_sha256(&k_date, &[region.as_bytes()]);
    let k_service = hmac_sha256(&k_region, &[b"s3"]);
    hmac_sha256(&k_service, &[b"aws4_request"])
}

/// What the signature says about itself, from the header or the query.
struct Auth {
    key_id: String,
    /// `YYYYMMDD` of the credential scope.
    date: String,
    region: String,
    /// `YYYYMMDDTHHMMSSZ`.
    amz_date: String,
    signed_headers: Vec<String>,
    signature: [u8; 32],
    payload: Payload,
    query: bool,
}

fn header_auth(value: &[u8], headers: &HeaderMap, now: i64) -> Result<Auth, S3Error> {
    let malformed = |message| S3Error::new(Code::AuthorizationHeaderMalformed, message);
    let value = std::str::from_utf8(value).map_err(|_| malformed("the Authorization header is not text"))?;
    let rest = value
        .strip_prefix(ALGORITHM)
        .and_then(|r| r.strip_prefix(' '))
        .ok_or_else(|| malformed("the algorithm is AWS4-HMAC-SHA256"))?;
    let (mut credential, mut signed, mut signature) = (None, None, None);
    for part in rest.split(',') {
        let (name, value) = part.trim().split_once('=').ok_or_else(|| malformed("Name=value, separated by commas"))?;
        let slot = match name {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed,
            "Signature" => &mut signature,
            _ => return Err(malformed("only Credential, SignedHeaders and Signature")),
        };
        if slot.replace(value).is_some() {
            return Err(malformed("each of Credential, SignedHeaders and Signature once"));
        }
    }
    let (Some(credential), Some(signed), Some(signature)) = (credential, signed, signature) else {
        return Err(malformed("Credential, SignedHeaders and Signature are all needed"));
    };
    let (key_id, date, region) = parse_credential(credential).ok_or_else(|| malformed("the credential's scope"))?;
    let signed_headers = parse_signed_headers(signed).ok_or_else(|| malformed("SignedHeaders"))?;
    let signature = unhex32(signature).ok_or_else(|| malformed("the signature is 64 hex digits"))?;

    let amz_date = header_text(headers, "x-amz-date")
        .ok_or_else(|| S3Error::new(Code::AccessDenied, "x-amz-date is needed"))?
        .to_owned();
    let time = parse_amz_date(&amz_date).ok_or_else(|| malformed("x-amz-date is YYYYMMDDTHHMMSSZ"))?;
    if amz_date.get(..8) != Some(date.as_str()) {
        return Err(malformed("the credential's date is x-amz-date's"));
    }
    if (now - time).abs() > SKEW_SECS {
        return Err(S3Error::new(Code::RequestTimeTooSkewed, "the request's time is more than 15 minutes off"));
    }
    let payload = match header_text(headers, "x-amz-content-sha256") {
        None => return Err(S3Error::new(Code::InvalidRequest, "x-amz-content-sha256 is needed")),
        Some(STREAMING_SIGNED) => Payload::StreamingSigned,
        Some(STREAMING_UNSIGNED_TRAILER) => Payload::StreamingUnsignedTrailer,
        Some(UNSIGNED_PAYLOAD) => {
            return Err(S3Error::new(Code::InvalidRequest, "an unsigned payload only with a presigned URL"));
        }
        Some(other) => match unhex32(other) {
            Some(hash) => Payload::Sha256(hash),
            None if other.starts_with("STREAMING-") => {
                return Err(S3Error::new(Code::NotImplemented, "this kind of streaming payload is not taken"));
            }
            None => return Err(S3Error::new(Code::InvalidArgument, "x-amz-content-sha256 is 64 hex digits")),
        },
    };
    for needed in ["host", "x-amz-content-sha256", "x-amz-date"] {
        if !signed_headers.iter().any(|h| h == needed) {
            return Err(S3Error::new(Code::AccessDenied, "host, x-amz-content-sha256 and x-amz-date must be signed"));
        }
    }
    Ok(Auth { key_id, date, region, amz_date, signed_headers, signature, payload, query: false })
}

fn query_auth(query: &str, now: i64) -> Result<Auth, S3Error> {
    let bad = |message| S3Error::new(Code::AuthorizationQueryParametersError, message);
    let param = |name: &str| -> Result<String, S3Error> {
        let mut found = None;
        for (n, v) in query_pairs(query) {
            if n == name && found.replace(v).is_some() {
                return Err(bad("each X-Amz- parameter once"));
            }
        }
        found.ok_or_else(|| bad("X-Amz-Algorithm, -Credential, -Date, -Expires, -SignedHeaders and -Signature"))
    };
    if param("X-Amz-Algorithm")? != ALGORITHM {
        return Err(bad("the algorithm is AWS4-HMAC-SHA256"));
    }
    let credential = param("X-Amz-Credential")?;
    let (key_id, date, region) = parse_credential(&credential).ok_or_else(|| bad("the credential's scope"))?;
    let amz_date = param("X-Amz-Date")?;
    let time = parse_amz_date(&amz_date).ok_or_else(|| bad("X-Amz-Date is YYYYMMDDTHHMMSSZ"))?;
    if amz_date.get(..8) != Some(date.as_str()) {
        return Err(bad("the credential's date is X-Amz-Date's"));
    }
    let expires = param("X-Amz-Expires")?;
    let expires: i64 = match expires.parse() {
        Ok(n) if (1..=PRESIGN_MAX_SECS).contains(&n) && expires.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => return Err(bad("X-Amz-Expires is 1 to 604800 seconds")),
    };
    if time - now > SKEW_SECS {
        return Err(S3Error::new(Code::AccessDenied, "the URL is not valid yet"));
    }
    if now > time + expires {
        return Err(S3Error::new(Code::AccessDenied, "the URL has expired"));
    }
    let signed_headers = parse_signed_headers(&param("X-Amz-SignedHeaders")?).ok_or_else(|| bad("SignedHeaders"))?;
    if !signed_headers.iter().any(|h| h == "host") {
        return Err(bad("host must be signed"));
    }
    let signature = unhex32(&param("X-Amz-Signature")?).ok_or_else(|| bad("the signature is 64 hex digits"))?;
    Ok(Auth { key_id, date, region, amz_date, signed_headers, signature, payload: Payload::Unsigned, query: true })
}

/// `<key id>/<YYYYMMDD>/<region>/s3/aws4_request`; the region is taken as sent.
fn parse_credential(credential: &str) -> Option<(String, String, String)> {
    let mut parts = credential.split('/');
    let (key_id, date, region) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next()? != "s3" || parts.next()? != "aws4_request" || parts.next().is_some() {
        return None;
    }
    let id_ok = !key_id.is_empty() && key_id.len() <= 128 && key_id.bytes().all(|b| b.is_ascii_graphic());
    let date_ok = date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit());
    let region_ok = !region.is_empty()
        && region.len() <= 64
        && region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    (id_ok && date_ok && region_ok).then(|| (key_id.to_owned(), date.to_owned(), region.to_owned()))
}

/// Lowercase names separated by `;`, in byte order, each once.
fn parse_signed_headers(text: &str) -> Option<Vec<String>> {
    let names: Vec<String> = text.split(';').map(str::to_owned).collect();
    let well_formed = names.iter().all(|n| {
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    });
    let ordered = names.windows(2).all(|w| w[0] < w[1]);
    (well_formed && ordered && names.len() <= 64).then_some(names)
}

/// `YYYYMMDDTHHMMSSZ` as Unix seconds.
pub fn parse_amz_date(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 16 || bytes.get(8) != Some(&b'T') || bytes.get(15) != Some(&b'Z') {
        return None;
    }
    let number = |range: Range<usize>| -> Option<u16> {
        let digits = text.get(range)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    };
    let small = |range: Range<usize>| number(range).and_then(|n| u8::try_from(n).ok());
    let month = time::Month::try_from(small(4..6)?).ok()?;
    let date = time::Date::from_calendar_date(i32::from(number(0..4)?), month, small(6..8)?).ok()?;
    let clock = time::Time::from_hms(small(9..11)?, small(11..13)?, small(13..15)?).ok()?;
    Some(time::PrimitiveDateTime::new(date, clock).assume_utc().unix_timestamp())
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// The request as SigV4 signs it: method, path, query, signed headers, payload.
fn canonical_request(method: &Method, uri: &Uri, headers: &HeaderMap, auth: &Auth) -> Result<Vec<u8>, S3Error> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(canonical_uri(uri.path())?.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(canonical_query(uri.query().unwrap_or(""), auth.query)?.as_bytes());
    out.push(b'\n');
    for name in &auth.signed_headers {
        let mut values = headers.get_all(name.as_str()).iter().peekable();
        if values.peek().is_none() {
            return Err(S3Error::new(Code::AccessDenied, "a signed header is missing"));
        }
        out.extend_from_slice(name.as_bytes());
        out.push(b':');
        let mut first = true;
        for value in values {
            if !first {
                out.push(b',');
            }
            first = false;
            trim_all(value.as_bytes(), &mut out);
        }
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(auth.signed_headers.join(";").as_bytes());
    out.push(b'\n');
    let payload = match auth.payload {
        Payload::Sha256(hash) => hex(&hash),
        Payload::Unsigned => UNSIGNED_PAYLOAD.to_owned(),
        Payload::StreamingSigned => STREAMING_SIGNED.to_owned(),
        Payload::StreamingUnsignedTrailer => STREAMING_UNSIGNED_TRAILER.to_owned(),
    };
    out.extend_from_slice(payload.as_bytes());
    Ok(out)
}

/// A header value without the white space around it, runs of spaces made one.
fn trim_all(value: &[u8], out: &mut Vec<u8>) {
    let start = value.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(value.len());
    let end = value.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |i| i + 1);
    let mut last_space = false;
    for &b in value.get(start..end).unwrap_or_default() {
        let space = b == b' ' || b == b'\t';
        if !(space && last_space) {
            out.push(if space { b' ' } else { b });
        }
        last_space = space;
    }
}

/// The path, each segment decoded and encoded once (S3 does not encode twice or normalise).
pub fn canonical_uri(path: &str) -> Result<String, S3Error> {
    if !path.starts_with('/') {
        return Err(S3Error::new(Code::InvalidRequest, "the path starts with /"));
    }
    let mut out = String::with_capacity(path.len() + 16);
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        encode_into(&mut out, &percent_decode(segment)?);
    }
    Ok(out)
}

/// The query's pairs decoded, encoded once, sorted; without the signature for presigned URLs.
pub fn canonical_query(query: &str, presigned: bool) -> Result<String, S3Error> {
    let mut pairs = Vec::new();
    for piece in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        let name = percent_decode(name)?;
        if presigned && name == b"X-Amz-Signature" {
            continue;
        }
        let mut n = String::new();
        encode_into(&mut n, &name);
        let mut v = String::new();
        encode_into(&mut v, &percent_decode(value)?);
        pairs.push((n, v));
    }
    pairs.sort();
    let mut out = String::with_capacity(query.len() + 16);
    for (i, (n, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(n);
        out.push('=');
        out.push_str(v);
    }
    Ok(out)
}

/// The decoded pairs of a query (lossy for what is not UTF-8: only for our own parameters).
pub fn query_pairs(query: &str) -> impl Iterator<Item = (String, String)> + '_ {
    query.split('&').filter(|p| !p.is_empty()).map(|piece| {
        let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
        let text = |s: &str| {
            percent_decode(s).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|_| s.to_owned())
        };
        (text(name), text(value))
    })
}

fn query_has(query: &str, name: &str) -> bool {
    query_pairs(query).any(|(n, _)| n == name)
}

/// `%XX` escapes decoded; `+` stays `+` (S3 clients send a space as `%20`).
pub fn percent_decode(text: &str) -> Result<Vec<u8>, S3Error> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let digit = |j: usize| bytes.get(j).and_then(|&c| (c as char).to_digit(16));
            let (Some(hi), Some(lo)) = (digit(i + 1), digit(i + 2)) else {
                return Err(S3Error::new(Code::InvalidRequest, "a % is followed by two hex digits"));
            };
            // Both are below 16.
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

/// RFC 3986 unreserved characters as they are, every other byte as `%XX`.
fn encode_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key and secret of AWS's S3 signing examples.
    const AWS_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const AWS_DATE: &str = "20130524T000000Z";

    fn aws_secrets(id: &str) -> (String, Option<Principal>) {
        if id == AWS_ID { (AWS_SECRET.to_owned(), Some(Principal::Control)) } else { ("x".repeat(40), None) }
    }

    fn at() -> i64 {
        parse_amz_date(AWS_DATE).unwrap()
    }

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> (Method, Uri, HeaderMap) {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
        }
        (method.parse().unwrap(), target.parse().unwrap(), map)
    }

    fn check(method: &str, target: &str, headers: &[(&str, &str)], now: i64) -> Result<Verified, S3Error> {
        let (m, u, h) = request(method, target, headers);
        verify_with(&aws_secrets, &m, &u, &h, now)
    }

    fn signed_by(signature: &str, signed: &str) -> String {
        format!(
            "AWS4-HMAC-SHA256 Credential={AWS_ID}/20130524/us-east-1/s3/aws4_request,SignedHeaders={signed},Signature={signature}"
        )
    }

    // AWS's "GET Object" example: a Range header among the signed ones.
    #[test]
    fn aws_example_get_object() {
        let auth = signed_by(
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            "host;range;x-amz-content-sha256;x-amz-date",
        );
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", AWS_DATE),
            ("authorization", auth.as_str()),
        ];
        let ok = check("GET", "/test.txt", &headers, at()).unwrap();
        assert_eq!(ok.principal, Principal::Control);
        assert_eq!(hex(&ok.chunks.seed), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
        // One byte of the range changed: another request.
        let mut changed = headers;
        changed[1] = ("range", "bytes=0-8");
        assert_eq!(check("GET", "/test.txt", &changed, at()).unwrap_err().code, Code::SignatureDoesNotMatch);
        // The path's escape spelled otherwise is the same path.
        assert!(check("GET", "/test%2etxt", &headers, at()).is_ok());
        // An x-amz- header the signature does not cover is refused; another header is not.
        let mut more = headers.to_vec();
        more.push(("x-amz-meta-note", "x"));
        assert_eq!(check("GET", "/test.txt", &more, at()).unwrap_err().code, Code::AccessDenied);
        more.pop();
        more.push(("user-agent", "x"));
        assert!(check("GET", "/test.txt", &more, at()).is_ok());
    }

    // AWS's "PUT Object" example: an escaped `$` in the path, a Date header, the body's hash.
    #[test]
    fn aws_example_put_object() {
        let body_hash = hex(&sha256(b"Welcome to Amazon S3."));
        assert_eq!(body_hash, "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072");
        let auth = signed_by(
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
        );
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("x-amz-date", AWS_DATE),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", body_hash.as_str()),
            ("authorization", auth.as_str()),
        ];
        let ok = check("PUT", "/test%24file.text", &headers, at()).unwrap();
        assert_eq!(ok.payload, Payload::Sha256(sha256(b"Welcome to Amazon S3.")));
        assert_eq!(check("PUT", "/test$file.text", &headers, at()).map(|v| v.principal), Ok(Principal::Control));
    }

    // AWS's bucket examples: a parameter without a value, and two sorted parameters.
    #[test]
    fn aws_example_bucket_queries() {
        for (target, signature) in [
            ("/?lifecycle", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"),
            ("/?max-keys=2&prefix=J", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"),
            ("/?prefix=J&max-keys=2", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"),
        ] {
            let auth = signed_by(signature, "host;x-amz-content-sha256;x-amz-date");
            let headers = [
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", AWS_DATE),
                ("authorization", auth.as_str()),
            ];
            assert!(check("GET", target, &headers, at()).is_ok(), "{target}");
        }
    }

    // AWS's presigned URL example, valid for a day.
    #[test]
    fn aws_example_presigned_get() {
        let target = "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let headers = [("host", "examplebucket.s3.amazonaws.com")];
        let ok = check("GET", target, &headers, at() + 3600).unwrap();
        assert_eq!(ok.payload, Payload::Unsigned);
        assert_eq!(check("GET", target, &headers, at() + 86_401).unwrap_err().code, Code::AccessDenied);
        assert_eq!(check("GET", target, &headers, at() - SKEW_SECS - 1).unwrap_err().code, Code::AccessDenied);
        assert!(check("GET", target, &headers, at() - SKEW_SECS).is_ok());
        assert_eq!(check("PUT", target, &headers, at()).unwrap_err().code, Code::SignatureDoesNotMatch);
        let other_host = [("host", "otherbucket.s3.amazonaws.com")];
        assert_eq!(check("GET", target, &other_host, at()).unwrap_err().code, Code::SignatureDoesNotMatch);
        // A header signature as well is refused, and so is a session token.
        let auth = signed_by(&"0".repeat(64), "host;x-amz-content-sha256;x-amz-date");
        let both = [("host", "examplebucket.s3.amazonaws.com"), ("authorization", auth.as_str())];
        assert_eq!(check("GET", target, &both, at()).unwrap_err().code, Code::InvalidArgument);
        let token = format!("{target}&X-Amz-Security-Token=abc");
        assert_eq!(check("GET", &token, &headers, at()).unwrap_err().code, Code::InvalidArgument);
    }

    // AWS's chunked upload example: the seed signature, then three chunks.
    #[test]
    fn aws_example_chunk_signatures() {
        let auth = signed_by(
            "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
            "content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class",
        );
        let headers = [
            ("host", "s3.amazonaws.com"),
            ("x-amz-date", AWS_DATE),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", STREAMING_SIGNED),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "66560"),
            ("content-length", "66824"),
            ("authorization", auth.as_str()),
        ];
        let ok = check("PUT", "/examplebucket/chunkObject.txt", &headers, at()).unwrap();
        assert_eq!(ok.payload, Payload::StreamingSigned);
        let mut previous = ok.chunks.seed;
        for (size, signature) in [
            (65_536, "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"),
            (1024, "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"),
            (0, "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"),
        ] {
            previous = ok.chunks.sign(&previous, &sha256(&vec![b'a'; size]));
            assert_eq!(hex(&previous), signature);
        }
    }

    #[test]
    fn times_and_ids() {
        let auth = signed_by(
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            "host;range;x-amz-content-sha256;x-amz-date",
        );
        let headers = [
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", AWS_DATE),
            ("authorization", auth.as_str()),
        ];
        assert!(check("GET", "/test.txt", &headers, at() + SKEW_SECS).is_ok());
        let late = check("GET", "/test.txt", &headers, at() + SKEW_SECS + 1);
        assert_eq!(late.unwrap_err().code, Code::RequestTimeTooSkewed);
        let early = check("GET", "/test.txt", &headers, at() - SKEW_SECS - 1);
        assert_eq!(early.unwrap_err().code, Code::RequestTimeTooSkewed);
        // An id that is not ours: refused after the same work.
        let stranger = auth.replace(AWS_ID, "AKIAIOSFODNN7EXAMPLF");
        let mut with_stranger = headers;
        with_stranger[4] = ("authorization", stranger.as_str());
        assert_eq!(check("GET", "/test.txt", &with_stranger, at()).unwrap_err().code, Code::InvalidAccessKeyId);
        // No signature at all.
        assert_eq!(check("GET", "/test.txt", &headers[..4], at()).unwrap_err().code, Code::AccessDenied);
    }

    #[test]
    fn malformed_headers_are_refused_before_any_work() {
        let base = [("host", "h"), ("x-amz-content-sha256", EMPTY_SHA256), ("x-amz-date", AWS_DATE)];
        let good_sig = "a".repeat(64);
        for auth in [
            "AWS4-HMAC-SHA1 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=host,Signature=x".to_owned(),
            "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=host".to_owned(),
            format!(
                "AWS4-HMAC-SHA256 Credential=a/20130524/r/sts/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={good_sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=a/20130525/r/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={good_sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=x-amz-date;host;x-amz-content-sha256,Signature={good_sig}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={}",
                "A".repeat(64)
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,Credential=b/20130524/r/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={good_sig}"
            ),
        ] {
            let mut headers = base.to_vec();
            headers.push(("authorization", auth.as_str()));
            let code = check("GET", "/b/k", &headers, at()).unwrap_err().code;
            assert_eq!(code, Code::AuthorizationHeaderMalformed, "{auth}");
        }
        // The date, the payload hash and the host must be signed.
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=host;x-amz-date,Signature={good_sig}"
        );
        let mut headers = base.to_vec();
        headers.push(("authorization", auth.as_str()));
        assert_eq!(check("GET", "/b/k", &headers, at()).unwrap_err().code, Code::AccessDenied);
        // An unsigned payload is only for presigned URLs.
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential=a/20130524/r/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={good_sig}"
        );
        let headers = [
            ("host", "h"),
            ("x-amz-content-sha256", UNSIGNED_PAYLOAD),
            ("x-amz-date", AWS_DATE),
            ("authorization", auth.as_str()),
        ];
        assert_eq!(check("GET", "/b/k", &headers, at()).unwrap_err().code, Code::InvalidRequest);
    }

    // From AWS's SigV4 test suite, with S3's rule of one encoding.
    #[test]
    fn canonical_forms() {
        assert_eq!(canonical_query("Param2=value2&Param1=value1", false).unwrap(), "Param1=value1&Param2=value2");
        assert_eq!(canonical_query("Param1=value2&Param1=Value1", false).unwrap(), "Param1=Value1&Param1=value2");
        assert_eq!(canonical_query("%E1%88%B4=bar", false).unwrap(), "%E1%88%B4=bar");
        let unreserved = "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        assert_eq!(
            canonical_query(&format!("{unreserved}={unreserved}"), false).unwrap(),
            format!("{unreserved}={unreserved}")
        );
        assert_eq!(canonical_query("a=b%2fc&uploads", false).unwrap(), "a=b%2Fc&uploads=");
        assert_eq!(canonical_query("x=1&X-Amz-Signature=abc", true).unwrap(), "x=1");
        assert_eq!(canonical_query("x=1&X-Amz-Signature=abc", false).unwrap(), "X-Amz-Signature=abc&x=1");
        assert_eq!(canonical_query("a=1+2", false).unwrap(), "a=1%2B2");
        assert!(canonical_query("a=%zz", false).is_err());
        assert_eq!(canonical_uri("/example space/").unwrap(), "/example%20space/");
        assert_eq!(canonical_uri("/example%20space/").unwrap(), "/example%20space/");
        assert_eq!(canonical_uri("/a%2Fb/c").unwrap(), "/a%2Fb/c");
        assert_eq!(canonical_uri("/b/k~1").unwrap(), "/b/k~1");
        assert!(canonical_uri("b/k").is_err());
        assert!(canonical_uri("/b/%4").is_err());
        let mut out = Vec::new();
        trim_all(b"  a   b \t c  ", &mut out);
        assert_eq!(out, b"a b c");
    }

    #[test]
    fn amz_dates() {
        assert_eq!(parse_amz_date("19700101T000000Z"), Some(0));
        assert_eq!(parse_amz_date("20130524T000000Z"), Some(1_369_353_600));
        for bad in
            ["20130524T000000", "20131324T000000Z", "20130524T250000Z", "2013-5-24T00000Z", "+0130524T000000Z", ""]
        {
            assert_eq!(parse_amz_date(bad), None, "{bad}");
        }
    }
}
