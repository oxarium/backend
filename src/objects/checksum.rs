//! What a body must hash to, worked out while it comes in: SHA-256 always (the signature's payload
//! hash, and what a read checks), MD5 for the ETag and `Content-MD5`, and the one checksum a
//! client may add (`x-amz-checksum-crc32`, WAL-G's; CRC32C, CRC64NVME and SHA-256 as well).

use crc::{CRC_32_ISCSI, CRC_32_ISO_HDLC, CRC_64_NVME, Crc, Table};
use http::HeaderMap;
use md5::Md5;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::error::{Code, S3Error};

/// Sixteen tables a CRC (16 KiB, 32 KiB for 64 bits): a byte at a time is far slower than the disk.
type Fast = Table<16>;
static CRC32: Crc<u32, Fast> = Crc::<u32, Fast>::new(&CRC_32_ISO_HDLC);
static CRC32C: Crc<u32, Fast> = Crc::<u32, Fast>::new(&CRC_32_ISCSI);
static CRC64NVME: Crc<u64, Fast> = Crc::<u64, Fast>::new(&CRC_64_NVME);

/// A checksum algorithm a client may name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Crc32,
    Crc32c,
    Crc64Nvme,
    Sha256,
}

impl Algorithm {
    /// From the header's name, `x-amz-checksum-<name>`.
    pub fn from_header(name: &str) -> Option<Self> {
        match name.strip_prefix("x-amz-checksum-")? {
            "crc32" => Some(Algorithm::Crc32),
            "crc32c" => Some(Algorithm::Crc32c),
            "crc64nvme" => Some(Algorithm::Crc64Nvme),
            "sha256" => Some(Algorithm::Sha256),
            _ => None,
        }
    }

    pub fn header(self) -> &'static str {
        match self {
            Algorithm::Crc32 => "x-amz-checksum-crc32",
            Algorithm::Crc32c => "x-amz-checksum-crc32c",
            Algorithm::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Algorithm::Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// The length of the value, in bytes.
    fn len(self) -> usize {
        match self {
            Algorithm::Crc32 | Algorithm::Crc32c => 4,
            Algorithm::Crc64Nvme => 8,
            Algorithm::Sha256 => 32,
        }
    }
}

/// A checksum a client sent: the algorithm and the value (big-endian bytes, base64 on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    pub algorithm: Algorithm,
    pub value: Vec<u8>,
}

impl Expected {
    /// Parses the base64 value of `algorithm`'s header.
    pub fn parse(algorithm: Algorithm, base64: &str) -> Result<Self, S3Error> {
        let value = data_encoding::BASE64
            .decode(base64.trim().as_bytes())
            .ok()
            .filter(|v| v.len() == algorithm.len())
            .ok_or_else(|| S3Error::new(Code::InvalidRequest, "a checksum is the base64 of its bytes"))?;
        Ok(Self { algorithm, value })
    }
}

/// What the request's headers say the body must hash to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// `Content-MD5`.
    pub md5: Option<[u8; 16]>,
    /// One `x-amz-checksum-*` header, or the one the trailer will carry.
    pub checksum: Option<Expected>,
    /// The algorithm the trailer names (`x-amz-trailer`), its value still to come.
    pub trailer: Option<Algorithm>,
}

impl Wanted {
    /// Reads `Content-MD5`, `x-amz-checksum-*` and `x-amz-trailer`. More than one checksum, or one
    /// we do not know (SHA-1), is refused rather than left unchecked.
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, S3Error> {
        let mut wanted = Wanted::default();
        if let Some(value) = headers.get("content-md5") {
            let bytes = value.to_str().ok().and_then(|v| data_encoding::BASE64.decode(v.trim().as_bytes()).ok());
            let md5: [u8; 16] = bytes
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| S3Error::new(Code::InvalidDigest, "Content-MD5 is the base64 of 16 bytes"))?;
            wanted.md5 = Some(md5);
        }
        for (name, value) in headers {
            let name = name.as_str();
            if !name.starts_with("x-amz-checksum-")
                || name == "x-amz-checksum-mode"
                || name == "x-amz-checksum-algorithm"
            {
                continue;
            }
            let algorithm = Algorithm::from_header(name)
                .ok_or_else(|| S3Error::new(Code::InvalidRequest, "checksums: CRC32, CRC32C, CRC64NVME or SHA-256"))?;
            let text = value.to_str().map_err(|_| S3Error::new(Code::InvalidRequest, "a checksum is base64"))?;
            if wanted.checksum.replace(Expected::parse(algorithm, text)?).is_some() {
                return Err(S3Error::new(Code::InvalidRequest, "one checksum a request"));
            }
        }
        if let Some(trailer) = headers.get("x-amz-trailer") {
            let name = trailer.to_str().unwrap_or("").trim().to_ascii_lowercase();
            let algorithm = Algorithm::from_header(&name)
                .ok_or_else(|| S3Error::new(Code::InvalidRequest, "the trailer carries one known checksum"))?;
            if wanted.checksum.is_some() {
                return Err(S3Error::new(Code::InvalidRequest, "one checksum a request"));
            }
            wanted.trailer = Some(algorithm);
        }
        Ok(wanted)
    }
}

/// An ETag (without quotes) from a SHA-256: its first 16 bytes in hex, as long as an MD5. ETags are
/// opaque to every client we serve, and the SHA-256 is computed anyway; for an object of parts it
/// is taken from the SHA-256 of the parts' SHA-256s, with `-<parts>`.
pub fn etag_of(sha256: &[u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(sha256.get(..16).unwrap_or_default())
}

/// The hashes of a body, fed as it comes.
#[derive(Clone)]
pub struct Hasher {
    sha256: Sha256,
    /// Only for a client that sent `Content-MD5`: a third of the work per byte otherwise.
    md5: Option<Md5>,
    extra: Extra,
    len: u64,
}

#[derive(Clone)]
enum Extra {
    None,
    Crc32(crc::Digest<'static, u32, Fast>),
    Crc32c(crc::Digest<'static, u32, Fast>),
    Crc64Nvme(crc::Digest<'static, u64, Fast>),
}

/// What a body hashed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sums {
    pub len: u64,
    pub sha256: [u8; 32],
    /// When `Content-MD5` asked for it.
    pub md5: Option<[u8; 16]>,
    /// The client's checksum, as it computed it, if it named one.
    pub checksum: Option<Expected>,
}

impl Hasher {
    /// Hashes SHA-256, MD5 if `md5` (the client sent `Content-MD5`), and `algorithm` if a client
    /// named one.
    pub fn new(algorithm: Option<Algorithm>, md5: bool) -> Self {
        let extra = match algorithm {
            None | Some(Algorithm::Sha256) => Extra::None,
            Some(Algorithm::Crc32) => Extra::Crc32(CRC32.digest()),
            Some(Algorithm::Crc32c) => Extra::Crc32c(CRC32C.digest()),
            Some(Algorithm::Crc64Nvme) => Extra::Crc64Nvme(CRC64NVME.digest()),
        };
        Self { sha256: Sha256::new(), md5: md5.then(Md5::new), extra, len: 0 }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        if let Some(md5) = &mut self.md5 {
            md5.update(data);
        }
        self.len += data.len() as u64;
        match &mut self.extra {
            Extra::None => {}
            Extra::Crc32(d) | Extra::Crc32c(d) => d.update(data),
            Extra::Crc64Nvme(d) => d.update(data),
        }
    }

    /// The sums; `sha256_named` says the client named SHA-256 as its checksum.
    pub fn finish(self, sha256_named: bool) -> Sums {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&self.sha256.finalize());
        let md5 = self.md5.map(|m| {
            let mut out = [0u8; 16];
            out.copy_from_slice(&m.finalize());
            out
        });
        let checksum = match self.extra {
            Extra::None if sha256_named => Some(Expected { algorithm: Algorithm::Sha256, value: sha256.to_vec() }),
            Extra::None => None,
            Extra::Crc32(d) => {
                Some(Expected { algorithm: Algorithm::Crc32, value: d.finalize().to_be_bytes().to_vec() })
            }
            Extra::Crc32c(d) => {
                Some(Expected { algorithm: Algorithm::Crc32c, value: d.finalize().to_be_bytes().to_vec() })
            }
            Extra::Crc64Nvme(d) => {
                Some(Expected { algorithm: Algorithm::Crc64Nvme, value: d.finalize().to_be_bytes().to_vec() })
            }
        };
        Sums { len: self.len, sha256, md5, checksum }
    }
}

impl Sums {
    /// The ETag of a whole object, in quotes: see [`etag_of`].
    pub fn etag(&self) -> String {
        format!("\"{}\"", etag_of(&self.sha256))
    }

    /// Checks what the client said against what came: `Content-MD5`, the checksum (from a header
    /// or the trailer), and a payload hash the signature covers.
    pub fn check(
        &self,
        wanted: &Wanted,
        trailer: Option<&Expected>,
        payload_sha256: Option<&[u8; 32]>,
    ) -> Result<(), S3Error> {
        if let Some(hash) = payload_sha256
            && !bool::from(hash.ct_eq(&self.sha256))
        {
            return Err(S3Error::new(Code::XAmzContentSHA256Mismatch, "the body's SHA-256 is not the one signed"));
        }
        if let Some(md5) = &wanted.md5 {
            let ours = self.md5.ok_or_else(|| S3Error::new(Code::InternalError, "the MD5 was not computed"))?;
            if !bool::from(md5.ct_eq(&ours)) {
                return Err(S3Error::new(Code::BadDigest, "the body's MD5 is not Content-MD5"));
            }
        }
        let expected = match (&wanted.checksum, wanted.trailer, trailer) {
            (Some(header), _, None) => Some(header),
            (None, Some(named), Some(sent)) if sent.algorithm == named => Some(sent),
            (None, Some(_), _) => return Err(S3Error::new(Code::IncompleteBody, "the trailer's checksum is missing")),
            (None, None, None) => None,
            _ => return Err(S3Error::new(Code::InvalidRequest, "a checksum came that was not announced")),
        };
        if let Some(expected) = expected {
            let matches = self.checksum.as_ref().is_some_and(|ours| {
                ours.algorithm == expected.algorithm && bool::from(ours.value.ct_eq(&expected.value))
            });
            if !matches {
                return Err(S3Error::new(Code::BadDigest, "the body's checksum is not the one sent"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (n, v) in pairs {
            map.append(http::HeaderName::from_bytes(n.as_bytes()).unwrap(), v.parse().unwrap());
        }
        map
    }

    fn sums(body: &[u8], algorithm: Option<Algorithm>) -> Sums {
        let mut h = Hasher::new(algorithm, true);
        // In pieces, as a body comes.
        for piece in body.chunks(7) {
            h.update(piece);
        }
        h.finish(algorithm == Some(Algorithm::Sha256))
    }

    #[test]
    fn known_values() {
        // The CRC catalogue's check values over "123456789".
        let s = sums(b"123456789", Some(Algorithm::Crc32));
        assert_eq!(s.checksum.unwrap().value, 0xcbf4_3926u32.to_be_bytes());
        let s = sums(b"123456789", Some(Algorithm::Crc32c));
        assert_eq!(s.checksum.unwrap().value, 0xe306_9283u32.to_be_bytes());
        let s = sums(b"123456789", Some(Algorithm::Crc64Nvme));
        assert_eq!(s.checksum.unwrap().value, 0xae8b_1486_0a79_9888u64.to_be_bytes());
        let s = sums(b"", None);
        assert_eq!(
            s.md5.map(|m| data_encoding::HEXLOWER.encode(&m)).as_deref(),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
        assert_eq!(s.etag(), "\"e3b0c44298fc1c149afbf4c8996fb924\"", "the SHA-256's first half");
        let mut no_md5 = Hasher::new(None, false);
        no_md5.update(b"x");
        let no_md5 = no_md5.finish(false);
        assert_eq!(no_md5.md5, None);
        let asked = Wanted { md5: Some([0; 16]), ..Wanted::default() };
        assert_eq!(no_md5.check(&asked, None, None).unwrap_err().code, Code::InternalError);
        assert_eq!(data_encoding::HEXLOWER.encode(&s.sha256), super::super::sigv4::EMPTY_SHA256);
        assert_eq!(s.len, 0);
    }

    #[test]
    fn headers_name_what_is_checked() {
        let body = b"Welcome to Amazon S3.";
        let crc = data_encoding::BASE64.encode(&sums(body, Some(Algorithm::Crc32)).checksum.unwrap().value);
        let md5 = data_encoding::BASE64.encode(&sums(body, None).md5.unwrap());
        let wanted = Wanted::from_headers(&headers(&[
            ("x-amz-checksum-crc32", crc.as_str()),
            ("content-md5", md5.as_str()),
            ("x-amz-checksum-mode", "ENABLED"),
        ]))
        .unwrap();
        assert_eq!(wanted.checksum.as_ref().unwrap().algorithm, Algorithm::Crc32);
        let got = sums(body, Some(Algorithm::Crc32));
        assert_eq!(got.check(&wanted, None, Some(&got.sha256)), Ok(()));
        let other = sums(b"Welcome to Amazon S4.", Some(Algorithm::Crc32));
        assert_eq!(other.check(&wanted, None, None).unwrap_err().code, Code::BadDigest);
        assert_eq!(
            other.check(&Wanted::default(), None, Some(&got.sha256)).unwrap_err().code,
            Code::XAmzContentSHA256Mismatch
        );
        // SHA-1 is not computed here, so it is refused rather than passed unchecked.
        assert!(Wanted::from_headers(&headers(&[("x-amz-checksum-sha1", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")])).is_err());
        assert!(Wanted::from_headers(&headers(&[("x-amz-checksum-crc32", "AAAA")])).is_err());
        assert!(Wanted::from_headers(&headers(&[("content-md5", "AAAA")])).is_err());
        let two = headers(&[("x-amz-checksum-crc32", "AAAAAA=="), ("x-amz-checksum-crc32c", "AAAAAA==")]);
        assert!(Wanted::from_headers(&two).is_err());
    }

    #[test]
    fn the_trailer_must_bring_what_it_named() {
        let body = b"0123456789";
        let got = sums(body, Some(Algorithm::Crc32));
        let wanted = Wanted::from_headers(&headers(&[("x-amz-trailer", "x-amz-checksum-crc32")])).unwrap();
        assert_eq!(wanted.trailer, Some(Algorithm::Crc32));
        let right = got.checksum.clone().unwrap();
        assert_eq!(got.check(&wanted, Some(&right), None), Ok(()));
        assert_eq!(got.check(&wanted, None, None).unwrap_err().code, Code::IncompleteBody);
        let wrong = Expected { algorithm: Algorithm::Crc32, value: vec![0, 0, 0, 0] };
        assert_eq!(got.check(&wanted, Some(&wrong), None).unwrap_err().code, Code::BadDigest);
        let other = Expected { algorithm: Algorithm::Crc32c, value: vec![0, 0, 0, 0] };
        assert_eq!(got.check(&wanted, Some(&other), None).unwrap_err().code, Code::IncompleteBody);
        assert_eq!(got.check(&Wanted::default(), Some(&right), None).unwrap_err().code, Code::InvalidRequest);
    }
}
