//! What an object holds, inside its encryption (self-host.md "What is saved"): named entries in a
//! fixed order, each with its length, then an end mark. `meta.json` first, `db.dump` last.
//!
//! Entry: the name's length (1 byte, 1..=64), the name, the content's length (8 bytes,
//! big-endian), the content. End: a name length of 0. Nothing may follow it.

use std::io::{self, Read, Write};

pub const META: &str = "meta.json";
pub const BACKEND_ENV: &str = "backend.env";
pub const OPERATOR_CERT: &str = "operator-cert.pem";
pub const OPERATOR_KEY: &str = "operator-key.pem";
/// The CA behind that certificate when the installer made both: what a client trusts.
pub const OPERATOR_CA: &str = "operator-ca.pem";
pub const DB_DUMP: &str = "db.dump";

/// The names in the order they are written; the operator's certificate, key and CA are optional.
const ORDER: [&str; 6] = [META, BACKEND_ENV, OPERATOR_CERT, OPERATOR_KEY, OPERATOR_CA, DB_DUMP];
const REQUIRED: [&str; 3] = [META, BACKEND_ENV, DB_DUMP];

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The bundle's length for entries of these names and lengths.
pub fn plain_len(entries: &[(&str, u64)]) -> u64 {
    entries.iter().map(|(name, len)| 1 + name.len() as u64 + 8 + len).sum::<u64>() + 1
}

/// Writes entries in [`ORDER`] to `out`.
pub struct BundleWriter<W: Write> {
    out: W,
    next: usize,
}

impl<W: Write> BundleWriter<W> {
    pub fn new(out: W) -> Self {
        Self { out, next: 0 }
    }

    /// Writes entry `name` with exactly `len` bytes from `content`.
    pub fn entry(&mut self, name: &str, len: u64, content: &mut impl Read) -> io::Result<()> {
        let at = ORDER.iter().position(|n| *n == name).ok_or_else(|| invalid(format!("unknown entry {name}")))?;
        if at < self.next {
            return Err(invalid(format!("entry {name} out of order")));
        }
        if let Some(missing) = REQUIRED.iter().find(|r| ORDER[self.next..at].contains(r)) {
            return Err(invalid(format!("entry {missing} missing before {name}")));
        }
        self.next = at + 1;
        let name_len = u8::try_from(name.len()).map_err(|_| invalid("entry name too long"))?;
        self.out.write_all(&[name_len])?;
        self.out.write_all(name.as_bytes())?;
        self.out.write_all(&len.to_be_bytes())?;
        let copied = io::copy(&mut content.take(len), &mut self.out)?;
        if copied != len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("entry {name}: {copied} of {len} bytes")));
        }
        Ok(())
    }

    /// Writes the end mark and gives back the output.
    pub fn finish(mut self) -> io::Result<W> {
        if let Some(missing) = REQUIRED.iter().find(|r| ORDER[self.next..].contains(r)) {
            return Err(invalid(format!("entry {missing} missing")));
        }
        self.out.write_all(&[0])?;
        Ok(self.out)
    }
}

/// Reads entries back, checking their names, order and the end.
pub struct BundleReader<R: Read> {
    input: R,
    next: usize,
    /// Bytes of the current entry not read yet.
    left: u64,
}

impl<R: Read> BundleReader<R> {
    pub fn new(input: R) -> Self {
        Self { input, next: 0, left: 0 }
    }

    /// The next entry's name and length, `None` after the end mark (and nothing after it). The
    /// content is read with [`Self::content`]; what is not read is skipped.
    pub fn next_entry(&mut self) -> io::Result<Option<(&'static str, u64)>> {
        if self.left > 0 {
            let skipped = io::copy(&mut (&mut self.input).take(self.left), &mut io::sink())?;
            if skipped != self.left {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "an entry is cut off"));
            }
            self.left = 0;
        }
        let mut len = [0u8; 1];
        self.input.read_exact(&mut len)?;
        if len[0] == 0 {
            if let Some(missing) = REQUIRED.iter().find(|r| ORDER[self.next..].contains(r)) {
                return Err(invalid(format!("entry {missing} missing")));
            }
            let mut more = [0u8; 1];
            if self.input.read(&mut more)? != 0 {
                return Err(invalid("bytes after the end mark"));
            }
            return Ok(None);
        }
        if usize::from(len[0]) > 64 {
            return Err(invalid("entry name too long"));
        }
        let mut name = vec![0u8; usize::from(len[0])];
        self.input.read_exact(&mut name)?;
        let at = ORDER
            .iter()
            .position(|n| n.as_bytes() == name.as_slice())
            .ok_or_else(|| invalid(format!("unknown entry {}", String::from_utf8_lossy(&name))))?;
        if at < self.next {
            return Err(invalid(format!("entry {} out of order", ORDER[at])));
        }
        if let Some(missing) = REQUIRED.iter().find(|r| ORDER[self.next..at].contains(r)) {
            return Err(invalid(format!("entry {missing} missing")));
        }
        self.next = at + 1;
        let mut size = [0u8; 8];
        self.input.read_exact(&mut size)?;
        self.left = u64::from_be_bytes(size);
        Ok(Some((ORDER[at], self.left)))
    }

    /// The current entry's content (exactly its length; a shorter input is an error, never an end).
    pub fn content(&mut self) -> EntryContent<'_, R> {
        EntryContent { reader: self }
    }
}

/// Reads one entry's content; ends at its length, fails when the input ends before.
pub struct EntryContent<'a, R: Read> {
    reader: &'a mut BundleReader<R>,
}

impl<R: Read> Read for EntryContent<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.reader.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.reader.left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.reader.input.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "an entry is cut off"));
        }
        self.reader.left -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(entries: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
        let mut w = BundleWriter::new(Vec::new());
        for (name, content) in entries {
            w.entry(name, content.len() as u64, &mut &content[..])?;
        }
        w.finish()
    }

    fn read_all(bytes: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut r = BundleReader::new(bytes);
        let mut out = Vec::new();
        while let Some((name, _)) = r.next_entry()? {
            let mut content = Vec::new();
            r.content().read_to_end(&mut content)?;
            out.push((name.to_owned(), content));
        }
        Ok(out)
    }

    #[test]
    fn entries_go_through_in_order() {
        let b = bundle(&[(META, b"{}"), (BACKEND_ENV, b"A=1\n"), (OPERATOR_CERT, b"c"), (DB_DUMP, b"PGDMP")]).unwrap();
        assert_eq!(plain_len(&[(META, 2), (BACKEND_ENV, 4), (OPERATOR_CERT, 1), (DB_DUMP, 5)]), b.len() as u64);
        let got = read_all(&b).unwrap();
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, [META, BACKEND_ENV, OPERATOR_CERT, DB_DUMP]);
        assert_eq!(got[3].1, b"PGDMP");
        // An entry not read is skipped.
        let mut r = BundleReader::new(&b[..]);
        assert_eq!(r.next_entry().unwrap(), Some((META, 2)));
        assert_eq!(r.next_entry().unwrap(), Some((BACKEND_ENV, 4)));
    }

    #[test]
    fn order_and_required_entries_are_kept_both_ways() {
        assert!(bundle(&[(BACKEND_ENV, b""), (META, b""), (DB_DUMP, b"")]).is_err());
        assert!(bundle(&[(META, b""), (DB_DUMP, b"")]).is_err());
        assert!(bundle(&[(META, b""), (BACKEND_ENV, b"")]).is_err());
        assert!(bundle(&[(META, b""), (BACKEND_ENV, b""), ("other", b""), (DB_DUMP, b"")]).is_err());
        // A writer that says more than it has.
        let mut w = BundleWriter::new(Vec::new());
        assert!(w.entry(META, 10, &mut &b"short"[..]).is_err());
    }

    #[test]
    fn a_cut_or_extended_bundle_is_never_taken_for_its_end() {
        let b = bundle(&[(META, b"{}"), (BACKEND_ENV, b"A=1\n"), (DB_DUMP, b"0123456789")]).unwrap();
        for cut in 0..b.len() {
            assert!(read_all(&b[..cut]).is_err(), "cut at {cut}");
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(read_all(&longer).is_err());
        // The dump's content cut short fails while it is read, it does not end early.
        let mut r = BundleReader::new(&b[..b.len() - 4]);
        while let Some((name, _)) = r.next_entry().unwrap() {
            let mut content = Vec::new();
            let read = r.content().read_to_end(&mut content);
            if name == DB_DUMP {
                assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                return;
            }
        }
        panic!("the dump entry was not reached");
    }
}
