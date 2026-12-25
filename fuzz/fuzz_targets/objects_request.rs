//! A request head (`METHOD target`, then `name: value` lines) through everything that reads one
//! before a byte of the body: the signature, the operation, the body's length, the scope, the
//! checksums. Nothing may panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxarium_backend::objects::checksum::Wanted;
use oxarium_backend::objects::keys::{Principal, Root};
use oxarium_backend::objects::request;
use oxarium_backend::objects::sigv4::{self, Payload};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let mut lines = text.split('\n');
    let Some((method, target)) = lines.next().and_then(|l| l.split_once(' ')) else { return };
    let (Ok(method), Ok(uri)) = (method.parse::<http::Method>(), target.trim_end().parse::<http::Uri>()) else {
        return;
    };
    let mut headers = http::HeaderMap::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        if let (Ok(name), Ok(value)) =
            (http::HeaderName::from_bytes(name.trim().as_bytes()), http::HeaderValue::from_str(value.trim()))
        {
            headers.append(name, value);
        }
    }
    let root = Root::new([7; 32]);
    // The time of AWS's examples, so that their dates are inside the window.
    let _ = sigv4::verify(&root, &method, &uri, &headers, 1_369_353_600);
    let _ = Wanted::from_headers(&headers);
    if let Ok(parsed) = request::parse(&method, &uri, &headers) {
        for payload in
            [Payload::Unsigned, Payload::StreamingSigned, Payload::StreamingUnsignedTrailer, Payload::Sha256([0; 32])]
        {
            let _ = request::body(&parsed.operation, &headers, payload, request::OBJECT_MAX);
        }
        let _ = request::authorize(&Principal::Database(uuid::Uuid::nil()), &parsed.operation);
        let _ = request::authorize(&Principal::Control, &parsed.operation);
    }
});
