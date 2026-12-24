//! An encrypted platform backup object (self-host.md "What is saved"): a header, then the content
//! in chunks of 64 KiB, each sealed with XChaCha20-Poly1305.
//!
//! * Header, 28 bytes: `OXPB`, the format (1), the recovery key's id (8 bytes), a random nonce
//!   prefix (15 bytes) of this object. It is the associated data of every chunk.
//! * Chunk `n`: [`CHUNK`] bytes of content (the last one fewer, possibly none) and a 16-byte tag.
//!   Its nonce is the prefix, `n` (8 bytes, big-endian) and 1 for the last chunk, else 0.
//!
//! So a chunk that was changed, moved, repeated or left out fails its tag, and so does an object
//! cut off at any point, at a chunk border too: its last chunk would carry the mark of a middle
//! one. [`Reader`] hands out nothing of a chunk before its tag was checked. Whoever can only
//! write to the bucket has no key and cannot make an object that [`Reader`] accepts.

use std::fmt;
use std::io::{self, Read, Write};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

use super::key::RecoveryKey;

/// Content bytes per chunk.
pub const CHUNK: usize = 64 << 10;
const TAG: usize = 16;
const MAGIC: [u8; 4] = *b"OXPB";
/// The format this code writes and reads.
pub const FORMAT: u8 = 1;
const PREFIX: usize = 15;
pub const HEADER_LEN: usize = 4 + 1 + 8 + PREFIX;

/// Why an object is not accepted. Carried inside the `io::Error` ([`io::ErrorKind::InvalidData`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Not a platform backup (another file, or nothing).
    NotABackup,
    /// Written by a later release in a format this one does not know.
    LaterFormat(u8),
    /// Made with another recovery key (its id is in the header).
    WrongKey { object_key_id: String },
    /// A chunk does not check: changed, moved, repeated, left out, the object cut off, or bytes
    /// after its end (they cannot be told from a damaged last chunk).
    Damaged { chunk: u64 },
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotABackup => f.write_str("not a platform backup"),
            Self::LaterFormat(v) => write!(f, "the backup is in format {v}, newer than this release reads ({FORMAT})"),
            Self::WrongKey { object_key_id } => {
                write!(f, "the backup was made with another recovery key (key id {object_key_id})")
            }
            Self::Damaged { chunk } => {
                write!(f, "the backup is damaged or cut off at chunk {chunk}: nothing of that chunk was used")
            }
        }
    }
}

impl std::error::Error for Refused {}

impl Refused {
    fn io(self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, self)
    }

    /// The reason inside an error from [`Reader`], if it is one.
    pub fn of(error: &io::Error) -> Option<&Self> {
        error.get_ref().and_then(|e| e.downcast_ref::<Self>())
    }
}

fn nonce(prefix: &[u8; PREFIX], chunk: u64, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..PREFIX].copy_from_slice(prefix);
    n[PREFIX..PREFIX + 8].copy_from_slice(&chunk.to_be_bytes());
    n[23] = u8::from(last);
    XNonce::from(n)
}

fn header(key: &RecoveryKey, prefix: &[u8; PREFIX]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..4].copy_from_slice(&MAGIC);
    h[4] = FORMAT;
    h[5..13].copy_from_slice(&key.id());
    h[13..].copy_from_slice(prefix);
    h
}

/// The length of the object that holds `content` bytes: known before it is written, so an
/// upload can announce it.
pub fn sealed_len(content: u64) -> u64 {
    let chunk = CHUNK as u64;
    let chunks = if content == 0 { 1 } else { content.div_ceil(chunk) };
    HEADER_LEN as u64 + content + TAG as u64 * chunks
}

/// Encrypts what is written to it into `inner`. [`Writer::finish`] writes the last chunk: an
/// object whose writer was dropped without it is refused as cut off.
pub struct Writer<W: Write> {
    inner: W,
    cipher: XChaCha20Poly1305,
    aad: [u8; HEADER_LEN],
    prefix: [u8; PREFIX],
    chunk: u64,
    buf: Vec<u8>,
    written: u64,
}

impl<W: Write> Writer<W> {
    /// Writes the header to `inner`.
    pub fn new(mut inner: W, key: &RecoveryKey) -> io::Result<Self> {
        let mut prefix = [0u8; PREFIX];
        getrandom::fill(&mut prefix).map_err(|e| io::Error::other(format!("OS randomness unavailable: {e}")))?;
        let aad = header(key, &prefix);
        inner.write_all(&aad)?;
        Ok(Self {
            inner,
            cipher: XChaCha20Poly1305::new(&key.cipher_key().into()),
            aad,
            prefix,
            chunk: 0,
            buf: Vec::with_capacity(CHUNK),
            written: HEADER_LEN as u64,
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt(&nonce(&self.prefix, self.chunk, last), Payload { msg: &self.buf, aad: &self.aad })
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.inner.write_all(&sealed)?;
        self.written += sealed.len() as u64;
        self.chunk = self.chunk.checked_add(1).ok_or_else(|| io::Error::other("too many chunks"))?;
        self.buf.clear();
        Ok(())
    }

    /// Seals the last chunk, flushes and gives back `inner` and the object's length in bytes.
    pub fn finish(mut self) -> io::Result<(W, u64)> {
        self.seal(true)?;
        self.inner.flush()?;
        Ok((self.inner, self.written))
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // A full chunk is sealed only once more follows: the last one may be full too.
        if self.buf.len() == CHUNK {
            self.seal(false)?;
        }
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    /// Flushes what is sealed; the open chunk stays open (it is not the last one yet).
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decrypts an object from `inner`, chunk by chunk, handing out only checked content.
pub struct Reader<R: Read> {
    inner: R,
    cipher: XChaCha20Poly1305,
    aad: [u8; HEADER_LEN],
    prefix: [u8; PREFIX],
    chunk: u64,
    /// One byte read ahead to know whether a full chunk is the last one.
    ahead: Option<u8>,
    plain: Vec<u8>,
    pos: usize,
    ended: bool,
    failed: Option<Refused>,
}

impl<R: Read> Reader<R> {
    /// Reads and checks the header: not a backup, a later format and a wrong key end here,
    /// before any content.
    pub fn new(mut inner: R, key: &RecoveryKey) -> io::Result<Self> {
        let mut aad = [0u8; HEADER_LEN];
        let got = read_full(&mut inner, &mut aad[..5])?;
        if got < 5 || aad[..4] != MAGIC || aad[4] == 0 {
            return Err(Refused::NotABackup.io());
        }
        if aad[4] > FORMAT {
            return Err(Refused::LaterFormat(aad[4]).io());
        }
        if read_full(&mut inner, &mut aad[5..])? < HEADER_LEN - 5 {
            return Err(Refused::NotABackup.io());
        }
        if aad[5..13] != key.id() {
            let object_key_id = aad[5..13].iter().map(|b| format!("{b:02x}")).collect();
            return Err(Refused::WrongKey { object_key_id }.io());
        }
        let mut prefix = [0u8; PREFIX];
        prefix.copy_from_slice(&aad[13..]);
        Ok(Self {
            inner,
            cipher: XChaCha20Poly1305::new(&key.cipher_key().into()),
            aad,
            prefix,
            chunk: 0,
            ahead: None,
            plain: Vec::new(),
            pos: 0,
            ended: false,
            failed: None,
        })
    }

    fn refuse(&mut self, why: Refused) -> io::Error {
        self.failed = Some(why.clone());
        why.io()
    }

    /// Reads, checks and opens the next chunk into `plain`.
    fn next_chunk(&mut self) -> io::Result<()> {
        let mut sealed = vec![0u8; CHUNK + TAG];
        let mut have = 0;
        if let Some(b) = self.ahead.take() {
            sealed[0] = b;
            have = 1;
        }
        have += read_full(&mut self.inner, &mut sealed[have..])?;
        let last = if have == sealed.len() {
            let mut one = [0u8; 1];
            match read_full(&mut self.inner, &mut one)? {
                0 => true,
                _ => {
                    self.ahead = Some(one[0]);
                    false
                }
            }
        } else {
            true
        };
        if have < TAG {
            return Err(self.refuse(Refused::Damaged { chunk: self.chunk }));
        }
        sealed.truncate(have);
        let opened = self
            .cipher
            .decrypt(&nonce(&self.prefix, self.chunk, last), Payload { msg: &sealed, aad: &self.aad })
            .map_err(|_| Refused::Damaged { chunk: self.chunk });
        let opened = match opened {
            Ok(p) => p,
            Err(why) => return Err(self.refuse(why)),
        };
        self.chunk += 1;
        self.plain = opened;
        self.pos = 0;
        self.ended = last;
        Ok(())
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(why) = &self.failed {
            return Err(why.clone().io());
        }
        while self.pos == self.plain.len() {
            if self.ended {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// The recovery key id in an object's header, without the key (`None`: not a backup of a format
/// this release reads).
pub fn key_id_of(header: &[u8]) -> Option<String> {
    (header.len() >= HEADER_LEN && header[..4] == MAGIC && header[4] == FORMAT)
        .then(|| header[5..13].iter().map(|b| format!("{b:02x}")).collect())
}

/// Reads until `buf` is full or the end; how many bytes came.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut have = 0;
    while have < buf.len() {
        match r.read(&mut buf[have..]) {
            Ok(0) => break,
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(have)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RecoveryKey {
        RecoveryKey::from_bytes([7; 32])
    }

    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ (i / 251) as u8).collect()
    }

    fn seal(data: &[u8]) -> Vec<u8> {
        let mut w = Writer::new(Vec::new(), &key()).unwrap();
        // Odd write sizes, so chunks are cut across writes.
        for part in data.chunks(10_007) {
            w.write_all(part).unwrap();
        }
        let (out, len) = w.finish().unwrap();
        assert_eq!(len, out.len() as u64);
        out
    }

    fn open(object: &[u8]) -> Result<Vec<u8>, Refused> {
        open_with(object, &key())
    }

    fn open_with(object: &[u8], key: &RecoveryKey) -> Result<Vec<u8>, Refused> {
        let mut out = Vec::new();
        Reader::new(object, key)
            .and_then(|mut r| r.read_to_end(&mut out))
            .map_err(|e| Refused::of(&e).cloned().unwrap_or_else(|| panic!("not a refusal: {e}")))?;
        Ok(out)
    }

    /// The sealed chunks of an object, after its header.
    fn chunks(object: &[u8]) -> Vec<&[u8]> {
        object[HEADER_LEN..].chunks(CHUNK + TAG).collect()
    }

    fn join(object: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut out = object[..HEADER_LEN].to_vec();
        for p in parts {
            out.extend_from_slice(p);
        }
        out
    }

    #[test]
    fn sizes_at_the_borders_go_through() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17] {
            let data = content(len);
            let object = seal(&data);
            let full = len / CHUNK;
            // A full last chunk carries the mark itself: no empty chunk after it.
            let expected_chunks = if len > 0 && len % CHUNK == 0 { full } else { full + 1 };
            assert_eq!(object.len(), HEADER_LEN + len + TAG * expected_chunks, "{len}");
            assert_eq!(sealed_len(len as u64), object.len() as u64, "{len}");
            assert_eq!(open(&object), Ok(data), "{len}");
        }
    }

    #[test]
    fn two_objects_of_the_same_content_differ() {
        let data = content(1000);
        assert_ne!(seal(&data), seal(&data));
    }

    #[test]
    fn every_changed_byte_of_a_chunk_or_the_header_is_refused() {
        let object = seal(&content(2 * CHUNK + 300));
        // Every byte of the header, and bytes all over the chunks (every 97th, the tags whole).
        let mut positions: Vec<usize> = (0..HEADER_LEN).collect();
        positions.extend((HEADER_LEN..object.len()).step_by(97));
        positions.extend(object.len() - TAG..object.len());
        for i in positions {
            let mut bad = object.clone();
            bad[i] ^= 0x01;
            let got = open(&bad);
            assert!(got.is_err(), "byte {i} changed and accepted");
            if i >= 13 {
                // Past magic, format and key id: a chunk fails.
                assert!(matches!(got, Err(Refused::Damaged { .. })), "byte {i}: {got:?}");
            }
        }
    }

    #[test]
    fn every_moved_missing_or_repeated_chunk_is_refused() {
        let object = seal(&content(4 * CHUNK + 1234));
        let c = chunks(&object);
        assert_eq!(c.len(), 5);
        for i in 0..c.len() {
            // Missing.
            let mut parts = c.clone();
            parts.remove(i);
            assert!(open(&join(&object, &parts)).is_err(), "chunk {i} left out");
            // Repeated.
            let mut parts = c.clone();
            parts.insert(i, c[i]);
            assert!(open(&join(&object, &parts)).is_err(), "chunk {i} repeated");
            // Moved (swapped with the next one).
            if i + 1 < c.len() {
                let mut parts = c.clone();
                parts.swap(i, i + 1);
                assert!(open(&join(&object, &parts)).is_err(), "chunks {i} and {} swapped", i + 1);
            }
        }
        // A chunk from another object of the same key at the same place.
        let other = seal(&content(4 * CHUNK + 1234));
        let mut parts = c.clone();
        parts[1] = chunks(&other)[1];
        assert_eq!(open(&join(&object, &parts)), Err(Refused::Damaged { chunk: 1 }));
    }

    #[test]
    fn a_cut_anywhere_is_refused_at_chunk_borders_too() {
        let object = seal(&content(3 * CHUNK + 500));
        let borders: Vec<usize> = (0..=3).map(|n| HEADER_LEN + n * (CHUNK + TAG)).collect();
        for &cut in borders.iter().chain(&[HEADER_LEN + 1, HEADER_LEN + TAG, object.len() - 1]) {
            let got = open(&object[..cut]);
            assert!(matches!(got, Err(Refused::Damaged { .. })), "cut at {cut}: {got:?}");
        }
        // Cut inside the header.
        for cut in [0, 3, 5, HEADER_LEN - 1] {
            assert_eq!(open(&object[..cut]), Err(Refused::NotABackup), "cut at {cut}");
        }
        // An object of exactly full chunks cut at its last border.
        let object = seal(&content(2 * CHUNK));
        assert!(open(&object[..HEADER_LEN + CHUNK + TAG]).is_err());
        // Bytes after the end.
        let mut longer = seal(&content(10));
        longer.push(0);
        assert!(open(&longer).is_err());
    }

    #[test]
    fn nothing_of_a_damaged_chunk_is_handed_out() {
        let data = content(2 * CHUNK + 10);
        let object = seal(&data);
        // The first chunk damaged: not one byte comes out.
        let mut bad = object.clone();
        bad[HEADER_LEN + 5] ^= 0xff;
        let mut r = Reader::new(&bad[..], &key()).unwrap();
        let mut buf = [0u8; 100];
        assert!(r.read(&mut buf).is_err());
        assert!(r.read(&mut buf).is_err(), "it stays refused");
        // The second damaged: the first chunk's content, then the refusal, nothing of the second.
        let mut bad = object.clone();
        bad[HEADER_LEN + CHUNK + TAG + 5] ^= 0xff;
        let mut r = Reader::new(&bad[..], &key()).unwrap();
        let mut got = Vec::new();
        let err = r.read_to_end(&mut got).unwrap_err();
        assert_eq!(Refused::of(&err), Some(&Refused::Damaged { chunk: 1 }));
        assert_eq!(got, data[..CHUNK]);
    }

    #[test]
    fn a_wrong_key_and_a_later_format_end_at_the_header() {
        let object = seal(&content(100));
        let other = RecoveryKey::from_bytes([8; 32]);
        assert_eq!(open_with(&object, &other), Err(Refused::WrongKey { object_key_id: key().id_hex() }));
        assert_eq!(key_id_of(&object), Some(key().id_hex()));
        let mut later = object.clone();
        later[4] = FORMAT + 1;
        assert_eq!(open(&later), Err(Refused::LaterFormat(FORMAT + 1)));
        assert_eq!(key_id_of(&later), None);
        // A key id rewritten to the right one does not help a wrong key: the chunks fail.
        let mut forged = object.clone();
        forged[5..13].copy_from_slice(&other.id());
        assert_eq!(open_with(&forged, &other), Err(Refused::Damaged { chunk: 0 }));
        for not in [&b""[..], b"OXPB", b"PK\x03\x04 a zip", &[b'O', b'X', b'P', b'B', 0, 0, 0]] {
            assert_eq!(open(not), Err(Refused::NotABackup), "{not:?}");
        }
    }

    #[test]
    fn a_writer_dropped_without_finish_leaves_an_object_that_is_refused() {
        let mut out = Vec::new();
        {
            let mut w = Writer::new(&mut out, &key()).unwrap();
            w.write_all(&content(3 * CHUNK)).unwrap();
            w.flush().unwrap();
        }
        assert!(open(&out).is_err());
    }
}
