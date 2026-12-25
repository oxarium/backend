//! `aws-chunked` bodies, decoded as they come: signed chunks (every chunk's signature checked
//! against the one before it) and unsigned chunks with a checksum in the trailer.
//!
//! Decoded bytes are handed on before their chunk's signature is checked (a chunk can be 5 MiB);
//! nothing may be committed before [`Decoder::finish`] says the whole body was right.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::checksum::{Algorithm, Expected};
use super::error::{Code, S3Error};
use super::sigv4::ChunkSigner;

/// The longest line: a size, `;chunk-signature=` and 64 hex digits, or a trailer.
const LINE_MAX: usize = 256;
/// At most this many trailer lines.
const TRAILERS_MAX: usize = 4;

/// How the chunks are covered.
#[derive(Clone, Debug)]
pub enum Mode {
    /// `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`.
    Signed(ChunkSigner),
    /// `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, with the algorithm `x-amz-trailer` named.
    UnsignedTrailer(Option<Algorithm>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// A chunk's size line.
    Size,
    /// A chunk's bytes.
    Data,
    /// The `\r\n` after a chunk's bytes (`seen` of them so far; `last` after the empty chunk).
    Crlf {
        seen: u8,
        last: bool,
    },
    /// A trailer line, or the empty line that ends the body.
    Trailer,
    Done,
}

#[derive(Clone)]
pub struct Decoder {
    mode: Mode,
    state: State,
    line: Vec<u8>,
    /// Bytes of the current chunk still to come.
    remaining: u64,
    /// The signature the current chunk claims, and the one before it.
    claimed: [u8; 32],
    previous: [u8; 32],
    chunk_sha256: Sha256,
    decoded: u64,
    decoded_len: u64,
    trailers: usize,
    trailer: Option<Expected>,
}

fn bad(message: &'static str) -> S3Error {
    S3Error::new(Code::IncompleteBody, message)
}

impl Decoder {
    /// A decoder for a body of `decoded_len` bytes once decoded (`x-amz-decoded-content-length`).
    pub fn new(mode: Mode, decoded_len: u64) -> Self {
        let previous = match &mode {
            Mode::Signed(signer) => signer.seed,
            Mode::UnsignedTrailer(_) => [0; 32],
        };
        Self {
            mode,
            state: State::Size,
            line: Vec::with_capacity(LINE_MAX),
            remaining: 0,
            claimed: [0; 32],
            previous,
            chunk_sha256: Sha256::new(),
            decoded: 0,
            decoded_len,
            trailers: 0,
            trailer: None,
        }
    }

    /// Feeds the next bytes of the body; decoded bytes go to `out` as they are found.
    pub fn feed(&mut self, mut input: &[u8], out: &mut dyn FnMut(&[u8]) -> Result<(), S3Error>) -> Result<(), S3Error> {
        while !input.is_empty() {
            match self.state {
                State::Size | State::Trailer => {
                    let (taken, complete) = match input.iter().position(|&b| b == b'\n') {
                        Some(i) => input.split_at(i + 1),
                        None => (input, &[][..]),
                    };
                    let ends_line = taken.last() == Some(&b'\n');
                    if self.line.len() + taken.len() > LINE_MAX {
                        return Err(bad("a chunk's line is too long"));
                    }
                    self.line.extend_from_slice(taken);
                    input = complete;
                    if ends_line {
                        let line = std::mem::take(&mut self.line);
                        let text = line.strip_suffix(b"\r\n").ok_or_else(|| bad("a chunk's line ends with CRLF"))?;
                        if self.state == State::Size { self.on_size(text)? } else { self.on_trailer(text)? }
                    }
                }
                State::Data => {
                    let n = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(input.len());
                    let (data, rest) = input.split_at(n);
                    if matches!(self.mode, Mode::Signed(_)) {
                        self.chunk_sha256.update(data);
                    }
                    out(data)?;
                    self.remaining -= n as u64;
                    self.decoded += n as u64;
                    input = rest;
                    if self.remaining == 0 {
                        self.end_of_chunk()?;
                        self.state = State::Crlf { seen: 0, last: false };
                    }
                }
                State::Crlf { seen, last } => {
                    let want = if seen == 0 { b'\r' } else { b'\n' };
                    if input.first() != Some(&want) {
                        return Err(bad("a chunk's bytes end with CRLF"));
                    }
                    input = input.get(1..).unwrap_or_default();
                    self.state = match (seen, last) {
                        (0, _) => State::Crlf { seen: 1, last },
                        (_, true) => State::Done,
                        (_, false) => State::Size,
                    };
                }
                State::Done => return Err(bad("bytes after the last chunk")),
            }
        }
        Ok(())
    }

    /// After the last byte of the body: the trailer's checksum, if one came.
    pub fn finish(self) -> Result<Option<Expected>, S3Error> {
        if self.state != State::Done {
            return Err(bad("the body ended inside a chunk"));
        }
        if self.decoded != self.decoded_len {
            return Err(bad("the chunks are shorter than x-amz-decoded-content-length"));
        }
        Ok(self.trailer)
    }

    fn on_size(&mut self, line: &[u8]) -> Result<(), S3Error> {
        let (size, signature) = match &self.mode {
            Mode::Signed(_) => {
                let text = std::str::from_utf8(line).map_err(|_| bad("a chunk's size line is text"))?;
                let (size, rest) = text.split_once(';').ok_or_else(|| bad("a signed chunk carries its signature"))?;
                let signature = rest.strip_prefix("chunk-signature=").ok_or_else(|| bad("chunk-signature="))?;
                (size, Some(signature))
            }
            Mode::UnsignedTrailer(_) => {
                (std::str::from_utf8(line).map_err(|_| bad("a chunk's size line is text"))?, None)
            }
        };
        if size.is_empty() || size.len() > 16 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("a chunk's size is hex"));
        }
        let size = u64::from_str_radix(size, 16).map_err(|_| bad("a chunk's size is hex"))?;
        if size > self.decoded_len - self.decoded {
            return Err(S3Error::new(Code::InvalidRequest, "the chunks are longer than x-amz-decoded-content-length"));
        }
        if let Some(signature) = signature {
            self.claimed = unhex(signature).ok_or_else(|| bad("a chunk's signature is 64 hex digits"))?;
        }
        self.remaining = size;
        if size > 0 {
            self.state = State::Data;
            return Ok(());
        }
        self.end_of_chunk()?;
        self.state = match self.mode {
            Mode::Signed(_) => State::Crlf { seen: 0, last: true },
            Mode::UnsignedTrailer(_) => State::Trailer,
        };
        Ok(())
    }

    /// Checks a signed chunk's signature once its bytes are in.
    fn end_of_chunk(&mut self) -> Result<(), S3Error> {
        let Mode::Signed(signer) = &self.mode else {
            return Ok(());
        };
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&std::mem::replace(&mut self.chunk_sha256, Sha256::new()).finalize());
        let expected = signer.sign(&self.previous, &sha);
        if !bool::from(expected.ct_eq(&self.claimed)) {
            return Err(S3Error::new(Code::SignatureDoesNotMatch, "a chunk's signature does not match"));
        }
        self.previous = expected;
        Ok(())
    }

    fn on_trailer(&mut self, line: &[u8]) -> Result<(), S3Error> {
        if line.is_empty() {
            self.state = State::Done;
            return Ok(());
        }
        self.trailers += 1;
        if self.trailers > TRAILERS_MAX {
            return Err(bad("too many trailer lines"));
        }
        let text = std::str::from_utf8(line).map_err(|_| bad("a trailer is text"))?;
        let (name, value) = text.split_once(':').ok_or_else(|| bad("a trailer is name:value"))?;
        let name = name.trim().to_ascii_lowercase();
        let Mode::UnsignedTrailer(named) = self.mode else {
            return Err(bad("signed chunks carry no trailer"));
        };
        let algorithm = Algorithm::from_header(&name)
            .filter(|a| Some(*a) == named)
            .ok_or_else(|| S3Error::new(Code::InvalidRequest, "a trailer that x-amz-trailer did not name"))?;
        if self.trailer.replace(Expected::parse(algorithm, value)?).is_some() {
            return Err(S3Error::new(Code::InvalidRequest, "the trailer's checksum came twice"));
        }
        Ok(())
    }
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    data_encoding::HEXLOWER.decode_mut(text.as_bytes(), &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::checksum::Hasher;
    use super::super::sigv4::{hex, signing_key};
    use super::*;

    /// AWS's chunked upload example.
    fn aws_signer() -> ChunkSigner {
        let key = signing_key("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524", "us-east-1");
        let seed = unhex("4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9").unwrap();
        ChunkSigner::new(key, "20130524T000000Z", "20130524/us-east-1/s3/aws4_request", seed)
    }

    fn aws_body() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(
            b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n",
        );
        body.extend_from_slice(&[b'a'; 65_536]);
        body.extend_from_slice(
            b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n",
        );
        body.extend_from_slice(&[b'a'; 1024]);
        body.extend_from_slice(
            b"\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n",
        );
        body
    }

    /// Decodes `body` fed `step` bytes at a time.
    fn decode(mode: Mode, decoded_len: u64, body: &[u8], step: usize) -> Result<(Vec<u8>, Option<Expected>), S3Error> {
        let mut decoder = Decoder::new(mode, decoded_len);
        let mut out = Vec::new();
        for piece in body.chunks(step.max(1)) {
            decoder.feed(piece, &mut |data| {
                out.extend_from_slice(data);
                Ok(())
            })?;
        }
        Ok((out, decoder.finish()?))
    }

    #[test]
    fn aws_example_in_any_pieces() {
        let body = aws_body();
        assert_eq!(body.len(), 66_824);
        for step in [1, 2, 3, 7, 85, 86, 87, 4096, 65_536, body.len()] {
            let (out, trailer) = decode(Mode::Signed(aws_signer()), 66_560, &body, step).unwrap();
            assert_eq!(out, vec![b'a'; 66_560], "step {step}");
            assert_eq!(trailer, None);
        }
    }

    #[test]
    fn a_changed_byte_or_signature_is_found() {
        let body = aws_body();
        let mut flipped = body.clone();
        flipped[1000] = b'b';
        let code = |b: &[u8], len| decode(Mode::Signed(aws_signer()), len, b, 4096).unwrap_err().code;
        assert_eq!(code(&flipped, 66_560), Code::SignatureDoesNotMatch);
        let last_sig = body.len() - 10;
        let mut resigned = body.clone();
        resigned[last_sig] = if resigned[last_sig] == b'0' { b'1' } else { b'0' };
        assert_eq!(code(&resigned, 66_560), Code::SignatureDoesNotMatch);
        // The chunks swapped: each signature is bound to the one before.
        let other_seed = {
            let mut s = aws_signer();
            s.seed[0] ^= 1;
            s
        };
        assert_eq!(
            decode(Mode::Signed(other_seed), 66_560, &body, 4096).unwrap_err().code,
            Code::SignatureDoesNotMatch
        );
        // Cut short, longer than announced, bytes after the end.
        assert_eq!(code(&body[..body.len() - 1], 66_560), Code::IncompleteBody);
        assert_eq!(code(&body, 66_559), Code::InvalidRequest);
        assert_eq!(code(&body, 66_561), Code::IncompleteBody);
        let mut more = body.clone();
        more.push(b'x');
        assert_eq!(code(&more, 66_560), Code::IncompleteBody);
    }

    fn trailed(data: &[u8], trailer: &str) -> Vec<u8> {
        let mut body = format!("{:x}\r\n", data.len()).into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n0\r\n");
        body.extend_from_slice(trailer.as_bytes());
        body.extend_from_slice(b"\r\n");
        body
    }

    #[test]
    fn unsigned_chunks_bring_their_checksum_in_the_trailer() {
        let data = b"hello, chunks";
        let mut h = Hasher::new(Some(Algorithm::Crc32), false);
        h.update(data);
        let crc = h.finish(false).checksum.unwrap();
        let line = format!("x-amz-checksum-crc32:{}\r\n", data_encoding::BASE64.encode(&crc.value));
        let body = trailed(data, &line);
        let mode = || Mode::UnsignedTrailer(Some(Algorithm::Crc32));
        for step in [1, 5, body.len()] {
            let (out, trailer) = decode(mode(), data.len() as u64, &body, step).unwrap();
            assert_eq!(out, data);
            assert_eq!(trailer.as_ref(), Some(&crc));
        }
        // A trailer that was not named, or none at all, or a broken line.
        let crc32c = line.replace("crc32:", "crc32c:");
        assert_eq!(decode(mode(), 13, &trailed(data, &crc32c), 3).unwrap_err().code, Code::InvalidRequest);
        assert_eq!(decode(mode(), 13, &trailed(data, ""), 3).unwrap().1, None);
        let no_crlf = replaced(&trailed(data, &line), b"\r\n0\r\n", b"\n0\r\n");
        assert_eq!(decode(mode(), 13, &no_crlf, 3).unwrap_err().code, Code::IncompleteBody);
        // Signed chunk lines are not unsigned ones.
        let signed = format!("{:x};chunk-signature={}\r\n", data.len(), hex(&[0; 32]));
        assert!(decode(mode(), 13, signed.as_bytes(), 3).is_err());
        let long = "f".repeat(17) + "\r\n";
        assert_eq!(decode(mode(), 13, long.as_bytes(), 3).unwrap_err().code, Code::IncompleteBody);
        let overlong = "1".repeat(LINE_MAX + 1);
        assert_eq!(decode(mode(), 13, overlong.as_bytes(), 3).unwrap_err().code, Code::IncompleteBody);
    }

    fn replaced(body: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = body.windows(from.len()).position(|w| w == from).unwrap();
        [&body[..at], to, &body[at + from.len()..]].concat()
    }
}
