//! A `.tar.gz` that others have packed, file after file, in memory and never on a disk. It holds
//! plain files under plain names. Anything else that a tar can say (links, devices, folders, a path
//! that leads out, a size that is not true) ends the reading, and so does more than was agreed on.

use std::io::{self, Read};
use std::ops::Range;

use flate2::bufread::GzDecoder;

const BLOCK: usize = 512;

/// `Read` gives the content of the file that [`Archive::next_file`] has named, and nothing after it.
pub struct Archive<'a> {
    from: io::Take<GzDecoder<&'a [u8]>>,
    /// What is unread of the file.
    left: u64,
    /// The zeros behind it, up to a whole block.
    filling: u64,
}

impl<'a> Archive<'a> {
    /// `unpacked_max`: so many bytes come out of it at most, whatever it says about itself.
    pub fn new(packed: &'a [u8], unpacked_max: u64) -> Self {
        Self { from: GzDecoder::new(packed).take(unpacked_max), left: 0, filling: 0 }
    }

    /// The name of the next file and its size. None: that was the last one, and what came out is what
    /// was packed.
    pub fn next_file(&mut self) -> io::Result<Option<(String, u64)>> {
        let rest = self.left + self.filling;
        let passed = io::copy(&mut self.from.by_ref().take(rest), &mut io::sink())?;
        (self.left, self.filling) = (0, 0);
        let mut head = [0; BLOCK];
        if passed < rest || !self.fill(&mut head)? {
            return Err(self.short());
        }
        if head.iter().all(|b| *b == 0) {
            // On to the end of it, where the checksum of all stands.
            io::copy(&mut self.from, &mut io::sink())?;
            return if self.from.limit() == 0 { Err(self.short()) } else { Ok(None) };
        }
        let (name, bytes) = plain_file(&head).map_err(io::Error::other)?;
        (self.left, self.filling) = (bytes, bytes.next_multiple_of(BLOCK as u64) - bytes);
        Ok(Some((name, bytes)))
    }

    /// Whether there was enough for all of `block`.
    fn fill(&mut self, block: &mut [u8]) -> io::Result<bool> {
        match self.from.read_exact(block) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            done => done.map(|()| true),
        }
    }

    /// Why it ends where it should go on.
    fn short(&self) -> io::Error {
        io::Error::other(if self.from.limit() == 0 { "it is too large unpacked" } else { "it ends too early" })
    }
}

impl Read for Archive<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let most = usize::try_from(self.left).unwrap_or(usize::MAX).min(into.len());
        let read = self.from.read(&mut into[..most])?;
        if read == 0 && most > 0 {
            return Err(self.short());
        }
        self.left -= read as u64;
        Ok(read)
    }
}

/// The name and the size in the head of a plain file (POSIX, "ustar").
fn plain_file(head: &[u8; BLOCK]) -> Result<(String, u64), &'static str> {
    const NAME: Range<usize> = 0..100;
    const SIZE: Range<usize> = 124..136;
    const SUM: Range<usize> = 148..156;
    const KIND: usize = 156;
    /// The folder of a name that is too long for its place.
    const FOLDER: usize = 345;

    // The sum counts its own place as blanks.
    let counted = |(at, byte): (usize, &u8)| u64::from(if SUM.contains(&at) { b' ' } else { *byte });
    let sum: u64 = head.iter().enumerate().map(counted).sum();
    if number(&head[SUM]) != Some(sum) {
        return Err("there is something else where a file should begin");
    }
    if !matches!(head[KIND], b'0' | 0) || head[FOLDER] != 0 {
        return Err("it holds something else than plain files");
    }
    let name = head[NAME].split(|b| *b == 0).next().unwrap_or_default();
    let fits = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    let is_part = |part: &[u8]| part.iter().all(fits) && !part.iter().all(|b| *b == b'.');
    if !name.split(|b| *b == b'/').all(is_part) {
        return Err("a file in it has a name that is none");
    }
    let bytes = number(&head[SIZE]).ok_or("a file in it has no size")?;
    Ok((String::from_utf8_lossy(name).into_owned(), bytes))
}

/// Octal digits, with blanks or zero bytes around them.
fn number(field: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(field).ok()?.trim_matches([' ', '\0']);
    u64::from_str_radix(digits, 8).ok()
}
