//! S3's error answer: a status, a code our clients act on, and an XML body.

use std::fmt;

/// The error codes we answer with. Clients act on a few of them: WAL-G and the backend on
/// `NoSuchKey`, WAL-G on `PreconditionFailed`, the AWS SDKs retry `RequestTimeout`, `SlowDown` and
/// `InternalError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    AccessDenied,
    AuthorizationHeaderMalformed,
    AuthorizationQueryParametersError,
    BadDigest,
    EntityTooLarge,
    EntityTooSmall,
    IncompleteBody,
    InsufficientStorage,
    InternalError,
    InvalidAccessKeyId,
    InvalidArgument,
    InvalidChunkSizeError,
    InvalidDigest,
    InvalidObjectName,
    InvalidPart,
    InvalidPartOrder,
    InvalidRange,
    InvalidRequest,
    MalformedXML,
    MethodNotAllowed,
    MissingContentLength,
    NoSuchBucket,
    NoSuchKey,
    NoSuchUpload,
    NotImplemented,
    PreconditionFailed,
    RequestTimeTooSkewed,
    RequestTimeout,
    SignatureDoesNotMatch,
    SlowDown,
    XAmzContentSHA256Mismatch,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::AccessDenied => "AccessDenied",
            Code::AuthorizationHeaderMalformed => "AuthorizationHeaderMalformed",
            Code::AuthorizationQueryParametersError => "AuthorizationQueryParametersError",
            Code::BadDigest => "BadDigest",
            Code::EntityTooLarge => "EntityTooLarge",
            Code::EntityTooSmall => "EntityTooSmall",
            Code::IncompleteBody => "IncompleteBody",
            Code::InsufficientStorage => "InsufficientStorage",
            Code::InternalError => "InternalError",
            Code::InvalidAccessKeyId => "InvalidAccessKeyId",
            Code::InvalidArgument => "InvalidArgument",
            Code::InvalidChunkSizeError => "InvalidChunkSizeError",
            Code::InvalidDigest => "InvalidDigest",
            Code::InvalidObjectName => "InvalidObjectName",
            Code::InvalidPart => "InvalidPart",
            Code::InvalidPartOrder => "InvalidPartOrder",
            Code::InvalidRange => "InvalidRange",
            Code::InvalidRequest => "InvalidRequest",
            Code::MalformedXML => "MalformedXML",
            Code::MethodNotAllowed => "MethodNotAllowed",
            Code::MissingContentLength => "MissingContentLength",
            Code::NoSuchBucket => "NoSuchBucket",
            Code::NoSuchKey => "NoSuchKey",
            Code::NoSuchUpload => "NoSuchUpload",
            Code::NotImplemented => "NotImplemented",
            Code::PreconditionFailed => "PreconditionFailed",
            Code::RequestTimeTooSkewed => "RequestTimeTooSkewed",
            Code::RequestTimeout => "RequestTimeout",
            Code::SignatureDoesNotMatch => "SignatureDoesNotMatch",
            Code::SlowDown => "SlowDown",
            Code::XAmzContentSHA256Mismatch => "XAmzContentSHA256Mismatch",
        }
    }

    pub fn status(self) -> u16 {
        match self {
            Code::AccessDenied
            | Code::InvalidAccessKeyId
            | Code::InvalidChunkSizeError
            | Code::RequestTimeTooSkewed
            | Code::SignatureDoesNotMatch => 403,
            Code::NoSuchBucket | Code::NoSuchKey | Code::NoSuchUpload => 404,
            Code::MethodNotAllowed => 405,
            Code::MissingContentLength => 411,
            Code::PreconditionFailed => 412,
            Code::InvalidRange => 416,
            Code::InternalError => 500,
            Code::NotImplemented => 501,
            Code::SlowDown => 503,
            Code::InsufficientStorage => 507,
            _ => 400,
        }
    }
}

/// An error answer. The message is for people reading logs; it never carries a secret, a
/// signature or what a signature was computed over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Error {
    pub code: Code,
    pub message: &'static str,
}

impl S3Error {
    pub const fn new(code: Code, message: &'static str) -> Self {
        Self { code, message }
    }

    pub fn status(&self) -> u16 {
        self.code.status()
    }

    /// The XML body. `resource` is the path asked for, `request_id` ours.
    pub fn to_xml(&self, resource: &str, request_id: &str) -> String {
        let mut out = String::with_capacity(160 + resource.len());
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>");
        out.push_str(self.code.as_str());
        out.push_str("</Code><Message>");
        escape_into(&mut out, self.message);
        out.push_str("</Message><Resource>");
        escape_into(&mut out, resource);
        out.push_str("</Resource><RequestId>");
        escape_into(&mut out, request_id);
        out.push_str("</RequestId></Error>");
        out
    }
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for S3Error {}

/// Text for an XML element or attribute.
pub fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_our_clients_act_on() {
        assert_eq!(Code::NoSuchKey.status(), 404);
        assert_eq!(Code::SignatureDoesNotMatch.status(), 403);
        assert_eq!(Code::InsufficientStorage.status(), 507);
        assert_eq!(Code::NotImplemented.status(), 501);
        assert_eq!(Code::MalformedXML.status(), 400);
    }

    #[test]
    fn the_body_escapes_what_it_echoes() {
        let xml = S3Error::new(Code::NoSuchKey, "no such key").to_xml("/b/a<b>&\"c\"", "r1");
        assert!(xml.contains("<Code>NoSuchKey</Code>"));
        assert!(xml.contains("<Resource>/b/a&lt;b&gt;&amp;&quot;c&quot;</Resource>"));
        assert!(!xml.contains("a<b>"));
    }
}
