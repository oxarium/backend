//! aws-chunked bodies in both modes, fed in pieces of any size: never a panic, never more bytes
//! out than came in, and the same answer whatever the pieces.
#![no_main]

use libfuzzer_sys::fuzz_target;
use oxarium_backend::objects::checksum::Algorithm;
use oxarium_backend::objects::chunked::{Decoder, Mode};
use oxarium_backend::objects::sigv4::ChunkSigner;

fn run(mode: Mode, decoded_len: u64, body: &[u8], step: usize) -> (Vec<u8>, bool) {
    let mut decoder = Decoder::new(mode, decoded_len);
    let mut out = Vec::new();
    for piece in body.chunks(step.max(1)) {
        let fed = decoder.feed(piece, &mut |data| {
            out.extend_from_slice(data);
            Ok(())
        });
        if fed.is_err() {
            return (out, false);
        }
    }
    let ok = decoder.finish().is_ok();
    (out, ok)
}

fuzz_target!(|data: &[u8]| {
    let [selector, step, a, b, body @ ..] = data else { return };
    let decoded_len = u64::from(u16::from_le_bytes([*a, *b]));
    let mode = || match selector % 3 {
        0 => Mode::UnsignedTrailer(Some(Algorithm::Crc32)),
        1 => Mode::UnsignedTrailer(None),
        _ => Mode::Signed(ChunkSigner::new([1; 32], "20130524T000000Z", "20130524/us-east-1/s3/aws4_request", [2; 32])),
    };
    let (out, ok) = run(mode(), decoded_len, body, usize::from(*step));
    assert!(out.len() <= body.len());
    let (whole, whole_ok) = run(mode(), decoded_len, body, body.len());
    assert_eq!(ok, whole_ok);
    if ok {
        assert_eq!(out, whole);
        assert_eq!(out.len() as u64, decoded_len);
    }
});
