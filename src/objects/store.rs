//! Objects on the local file system: written to `tmp/`, synced, renamed into place, the directory
//! synced; read back with their SHA-256 checked before the last byte is handed out.
//!
//! Layout under the data root: `objects/<bucket>/<key>` with a key's parts as directories named
//! `<part>~` (`~` is never in a key, so `a` the object and `a/` the folder live side by side),
//! `tmp/` for writes in progress, `uploads/<id>/` for multipart uploads in progress and
//! `parts/<id>/` for the parts of completed ones. Every path is opened with
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` below the root, one part at a time.
//!
//! An object file starts with a header of [`HEADER`] bytes (length, SHA-256, the client's
//! checksum, the content type, the time, a CRC of the header), then the bytes. The header is
//! written before the file is synced and renamed, so a key shows a whole object or none, on any
//! file system (no extended attributes needed).
//!
//! A completed multipart upload copies no bytes: its parts stay the files they were written as,
//! their folder is renamed from `uploads/<id>/` to `parts/<id>/`, and the file at the key holds the
//! header (with the upload's id) and the list of its parts: number, length and SHA-256 of each,
//! then a CRC of the list. A read goes through the parts and checks each against its own SHA-256.
//! Overwriting or deleting such a key removes the key first, then the folder; a folder whose key
//! does not name it is swept after a day.
//!
//! The store knows the bytes it holds ([`Store::used`]): counted once ([`Store::count`]), then kept
//! with every file that comes or goes. A process that ends well leaves the count to the next one in
//! the file `count` ([`Store::leave`], [`Store::resume`]).

use std::collections::{BTreeMap, BinaryHeap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::checksum::{Algorithm, Expected, Hasher, Sums, etag_of};
use super::error::{Code, S3Error};
use super::keys::check_prefix;
use super::request::{ListQuery, upload_id_ok};
use super::xml::CompletePart;

/// The bytes before an object's own.
pub const HEADER: usize = 256;
const MAGIC: &[u8; 8] = b"OXOBJ\x01\n\0";
/// What a file takes on disk is counted in blocks of this size (`st_blocks` is not used: some file
/// systems fill it in seconds after the sync).
const BLOCK: u64 = 4096;
/// The smallest part of a multipart upload but the last (S3's rule).
pub const PART_MIN: u64 = 5 << 20;
/// What a directory for a key's part is named after: never in a key.
const DIR_MARK: char = '~';
const CONTENT_TYPE_MAX: usize = 127;
/// A write left in `tmp/` this long, or an upload this long, is a crash's leftover.
pub const TMP_MAX_AGE: i64 = 60 * 60;
pub const UPLOAD_MAX_AGE: i64 = 24 * 60 * 60;
/// The note between two processes: `<head> <bytes used> <time of the last sweep> <CRC-32 of these>`.
const NOTE: &str = "count";
const NOTE_HEAD: &str = "oxarium-storage-1";
/// One part in an object's list: number (2 bytes), length (8), SHA-256 (32).
const ENTRY: usize = 42;
/// The parts a read opens when it starts, so that a delete meanwhile does not cut it; the rest
/// are opened when the read reaches them.
pub const OPEN_PARTS: usize = 64;
/// Folders a delete of many keys keeps open to sync at its end; more are synced on the way.
const DIRTY_MAX: usize = 64;

fn internal(message: &'static str) -> S3Error {
    S3Error::new(Code::InternalError, message)
}

fn io_error(errno: Errno) -> S3Error {
    match errno {
        Errno::NOSPC | Errno::DQUOT => S3Error::new(Code::InsufficientStorage, "the disk is full"),
        _ => internal("the disk refused"),
    }
}

fn std_error(error: &std::io::Error) -> S3Error {
    io_error(error.raw_os_error().map_or(Errno::IO, Errno::from_raw_os_error))
}

fn no_such_key() -> S3Error {
    S3Error::new(Code::NoSuchKey, "there is no such key")
}

fn no_upload() -> S3Error {
    S3Error::new(Code::NoSuchUpload, "there is no such upload")
}

/// What a stored object says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub len: u64,
    /// The SHA-256 of the bytes; for an object of parts, of the parts' SHA-256s one after another.
    pub sha256: [u8; 32],
    /// 0 for a single PUT, the number of parts for an object of parts.
    pub parts: u16,
    /// The upload an object of parts came from (its id's 16 bytes).
    pub upload: Option<[u8; 16]>,
    pub checksum: Option<Expected>,
    pub content_type: String,
    /// Unix seconds.
    pub modified: i64,
}

impl Meta {
    /// S3's ETag, in quotes: from the SHA-256 ([`etag_of`]), with `-<parts>` for an object of parts.
    pub fn etag(&self) -> String {
        let hex = etag_of(&self.sha256);
        if self.parts == 0 { format!("\"{hex}\"") } else { format!("\"{hex}-{}\"", self.parts) }
    }

    /// Bytes 0-8 the magic, 8-16 the length, 16-48 the SHA-256, 48-64 the upload's id (zero for a
    /// single PUT), 64-72 the time, 72 the checksum's algorithm, 73 its length, 74-106 its value,
    /// 106-108 the parts, 108 the content type's length, 109-236 the content type, the last 4 a
    /// CRC-32 of the rest. Numbers little-endian.
    fn encode(&self) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..8].copy_from_slice(MAGIC);
        h[8..16].copy_from_slice(&self.len.to_le_bytes());
        h[16..48].copy_from_slice(&self.sha256);
        if let Some(id) = &self.upload {
            h[48..64].copy_from_slice(id);
        }
        h[64..72].copy_from_slice(&self.modified.to_le_bytes());
        if let Some(c) = &self.checksum {
            h[72] = algorithm_byte(c.algorithm);
            let n = c.value.len().min(32);
            h[73] = n as u8;
            h[74..74 + n].copy_from_slice(&c.value[..n]);
        }
        h[106..108].copy_from_slice(&self.parts.to_le_bytes());
        let ct = self.content_type.as_bytes();
        let n = ct.len().min(CONTENT_TYPE_MAX);
        h[108] = n as u8;
        h[109..109 + n].copy_from_slice(&ct[..n]);
        let crc = crc32(&h[..HEADER - 4]);
        h[HEADER - 4..].copy_from_slice(&crc.to_le_bytes());
        h
    }

    fn decode(h: &[u8; HEADER]) -> Option<Self> {
        let word = |r: std::ops::Range<usize>| -> Option<[u8; 8]> { h.get(r)?.try_into().ok() };
        let crc = u32::from_le_bytes(h.get(HEADER - 4..)?.try_into().ok()?);
        if h.get(..8)? != MAGIC || crc != crc32(h.get(..HEADER - 4)?) {
            return None;
        }
        let checksum = match h[72] {
            0 => None,
            byte => {
                let algorithm = byte_algorithm(byte)?;
                let n = usize::from(h[73]);
                Some(Expected { algorithm, value: h.get(74..74 + n)?.to_vec() })
            }
        };
        let parts = u16::from_le_bytes(h.get(106..108)?.try_into().ok()?);
        let upload: [u8; 16] = h.get(48..64)?.try_into().ok()?;
        let n = usize::from(h[108]);
        Some(Meta {
            len: u64::from_le_bytes(word(8..16)?),
            sha256: h.get(16..48)?.try_into().ok()?,
            parts,
            upload: (parts > 0).then_some(upload),
            modified: i64::from_le_bytes(word(64..72)?),
            checksum,
            content_type: String::from_utf8(h.get(109..109 + n)?.to_vec()).ok()?,
        })
    }

    /// The file's size this header promises: the bytes, or the list of parts and its CRC.
    fn file_len(&self) -> u64 {
        if self.parts == 0 { HEADER as u64 + self.len } else { (HEADER + usize::from(self.parts) * ENTRY + 4) as u64 }
    }
}

/// One part of an object of parts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    number: u16,
    len: u64,
    sha256: [u8; 32],
}

fn encode_entries(entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * ENTRY + 4);
    for e in entries {
        out.extend_from_slice(&e.number.to_le_bytes());
        out.extend_from_slice(&e.len.to_le_bytes());
        out.extend_from_slice(&e.sha256);
    }
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// The list after the header, checked against its CRC and against the header's length and SHA-256.
fn decode_entries(bytes: &[u8], meta: &Meta) -> Option<Vec<Entry>> {
    let (list, crc) = bytes.split_at_checked(bytes.len().checked_sub(4)?)?;
    if list.len() != usize::from(meta.parts) * ENTRY || u32::from_le_bytes(crc.try_into().ok()?) != crc32(list) {
        return None;
    }
    let mut entries = Vec::with_capacity(usize::from(meta.parts));
    let mut whole = Sha256::new();
    let mut len = 0u64;
    let (chunks, _) = list.as_chunks::<ENTRY>();
    for chunk in chunks {
        let e = Entry {
            number: u16::from_le_bytes(chunk.get(..2)?.try_into().ok()?),
            len: u64::from_le_bytes(chunk.get(2..10)?.try_into().ok()?),
            sha256: chunk.get(10..42)?.try_into().ok()?,
        };
        whole.update(e.sha256);
        len = len.checked_add(e.len)?;
        entries.push(e);
    }
    let ok = len == meta.len && bool::from(whole.finalize().as_slice().ct_eq(&meta.sha256));
    ok.then_some(entries)
}

fn note(used: u64, swept: i64) -> String {
    let text = format!("{NOTE_HEAD} {used} {swept}");
    let crc = crc32(text.as_bytes());
    format!("{text} {crc:08x}\n")
}

fn parse_note(text: &str) -> Option<(u64, i64)> {
    let (rest, _) = text.strip_suffix('\n')?.rsplit_once(' ')?;
    let (used, swept) = rest.strip_prefix(NOTE_HEAD)?.strip_prefix(' ')?.split_once(' ')?;
    let parsed = (used.parse().ok()?, swept.parse().ok()?);
    // Written again it is the same line: digits, spaces and CRC.
    (note(parsed.0, parsed.1) == text).then_some(parsed)
}

static HEADER_CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);

fn crc32(data: &[u8]) -> u32 {
    HEADER_CRC.checksum(data)
}

fn signed(bytes: u64) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

/// A file's modification time in Unix seconds (`st_mtime` is `i64` on 64-bit, narrower elsewhere).
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
fn mtime(stat: &rustix::fs::Stat) -> i64 {
    stat.st_mtime as i64
}

fn algorithm_byte(a: Algorithm) -> u8 {
    match a {
        Algorithm::Crc32 => 1,
        Algorithm::Crc32c => 2,
        Algorithm::Crc64Nvme => 3,
        Algorithm::Sha256 => 4,
    }
}

fn byte_algorithm(b: u8) -> Option<Algorithm> {
    match b {
        1 => Some(Algorithm::Crc32),
        2 => Some(Algorithm::Crc32c),
        3 => Some(Algorithm::Crc64Nvme),
        4 => Some(Algorithm::Sha256),
        _ => None,
    }
}

/// Unix seconds now.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn random_hex(bytes: usize) -> Result<String, S3Error> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| internal("no randomness"))?;
    Ok(data_encoding::HEXLOWER.encode(&buf))
}

fn id_bytes(id: &str) -> Option<[u8; 16]> {
    data_encoding::HEXLOWER.decode(id.as_bytes()).ok()?.try_into().ok()
}

fn id_text(id: &[u8; 16]) -> String {
    data_encoding::HEXLOWER.encode(id)
}

fn part_name(number: u16) -> String {
    format!("p{number:05}")
}

const BENEATH: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS).union(ResolveFlags::NO_MAGICLINKS);

fn open_dir(parent: impl AsFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(parent, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty(), BENEATH)
}

fn open_file(parent: impl AsFd, name: &str) -> Result<File, Errno> {
    rustix::fs::openat2(parent, name, OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty(), BENEATH)
        .map(File::from)
}

fn create_file(parent: impl AsFd, name: &str) -> Result<File, Errno> {
    rustix::fs::openat2(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
        BENEATH,
    )
    .map(File::from)
}

/// Makes `name` in `parent` if it is not there; syncs `parent` when it was made.
fn ensure_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd, Errno> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => rustix::fs::fsync(parent)?,
        Err(Errno::EXIST) => {}
        Err(e) => return Err(e),
    }
    open_dir(parent, name)
}

fn dir_name(segment: &str) -> String {
    format!("{segment}{DIR_MARK}")
}

/// `file` at the first byte of its content: after the header for an object's file as it lies in a
/// data root, at 0 for any other. (The bytes of an object of parts are not in its file.)
pub fn at_content(mut file: File) -> std::io::Result<File> {
    let object = read_header(&mut file).is_some_and(|meta| meta.parts == 0);
    file.seek(SeekFrom::Start(if object { HEADER as u64 } else { 0 }))?;
    Ok(file)
}

/// Reads and checks a header at the start of `file`.
fn read_header(file: &mut File) -> Option<Meta> {
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header).ok()?;
    Meta::decode(&header)
}

/// A write in `tmp/`: its bytes are hashed as they go; dropped before a commit, it is removed.
pub struct Writer {
    file: Option<File>,
    tmp: OwnedFd,
    name: String,
    hasher: Hasher,
    sha256_named: bool,
}

impl Writer {
    pub fn write(&mut self, data: &[u8]) -> Result<(), S3Error> {
        self.hasher.update(data);
        let file = self.file.as_mut().ok_or_else(|| internal("the write is closed"))?;
        file.write_all(data).map_err(|e| std_error(&e))
    }

    /// The sums of what was written, for the caller to check before [`Store::commit`].
    pub fn sums(&self) -> Sums {
        self.hasher.clone().finish(self.sha256_named)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = rustix::fs::unlinkat(&self.tmp, self.name.as_str(), AtFlags::empty());
        }
    }
}

/// One piece of what a read hands out: the whole object, or one of its parts.
struct Piece {
    /// Open, positioned after the header; `None` until the read reaches a part past the first 64.
    file: Option<File>,
    number: u16,
    len: u64,
    sha256: [u8; 32],
}

/// An object being read: its bytes, each piece checked against the SHA-256 it was written with, or
/// only some of them ([`Reader::only`]).
pub struct Reader {
    meta: Meta,
    pieces: std::collections::VecDeque<Piece>,
    /// The parts' folder, for the parts opened late.
    parts_dir: Option<OwnedFd>,
    remaining: u64,
    sha256: Sha256,
    /// How much of a part of the object is still to come. `None`: it comes whole.
    part: Option<u64>,
}

impl Reader {
    pub fn meta(&self) -> &Meta {
        &self.meta
    }

    /// Of an object that nothing was read of yet only `len` bytes, from `from` on. They are not
    /// checked, since a SHA-256 is that of a whole piece: who asks for them has to do it.
    pub fn only(mut self, from: u64, len: u64) -> Result<Self, S3Error> {
        let mut before = from;
        while before >= self.remaining && !self.pieces.is_empty() {
            before -= self.remaining;
            self.next_piece();
        }
        if len > 0 {
            let place = i64::try_from(before).map_err(|_| internal("a place behind every end"))?;
            self.file()?.seek(SeekFrom::Current(place)).map_err(|e| std_error(&e))?;
        }
        self.remaining -= before.min(self.remaining);
        self.part = Some(len);
        Ok(self)
    }

    /// The file of the first piece, where it is read next.
    fn file(&mut self) -> Result<&mut File, S3Error> {
        let piece = self.pieces.front_mut().ok_or_else(|| internal("no piece is left"))?;
        if piece.file.is_none() {
            let dir = self.parts_dir.as_ref().ok_or_else(|| internal("a part has no folder"))?;
            piece.file = Some(open_part(dir, piece)?);
        }
        piece.file.as_mut().ok_or_else(|| internal("a part is not open"))
    }

    /// The next bytes into `buf`; 0 at the end. A piece's last bytes come only after the piece
    /// matched its SHA-256: a damaged object ends in an error, never in wrong bytes taken as right.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, S3Error> {
        let most = usize::try_from(self.part.unwrap_or(u64::MAX)).unwrap_or(usize::MAX).min(buf.len());
        if most == 0 {
            return Ok(0);
        }
        // An empty piece has nothing to read, but a SHA-256 as well.
        while self.remaining == 0 && !self.pieces.is_empty() {
            self.end_piece()?;
        }
        if self.pieces.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(most);
        let slice = buf.get_mut(..want).unwrap_or_default();
        self.file()?.read_exact(slice).map_err(|_| internal("a stored object is shorter than it says"))?;
        self.remaining -= want as u64;
        match &mut self.part {
            Some(left) => *left -= want as u64,
            None => self.sha256.update(&*slice),
        }
        if self.remaining == 0 {
            self.end_piece()?;
        }
        Ok(want)
    }

    /// All of the first piece was read, or all that is wanted of it.
    fn end_piece(&mut self) -> Result<(), S3Error> {
        let got = std::mem::take(&mut self.sha256).finalize();
        let is_right = |piece: &Piece| bool::from(got.as_slice().ct_eq(&piece.sha256));
        if self.part.is_none() && !self.pieces.front().is_some_and(is_right) {
            return Err(internal("a stored object does not match its SHA-256"));
        }
        self.next_piece();
        Ok(())
    }

    fn next_piece(&mut self) {
        self.pieces.pop_front();
        self.remaining = self.pieces.front().map_or(0, |p| p.len);
    }
}

/// Opens part `piece` in `dir` and checks its header against the object's list.
fn open_part(dir: &OwnedFd, piece: &Piece) -> Result<File, S3Error> {
    let mut file = open_file(dir, &part_name(piece.number)).map_err(|_| internal("a part of the object is gone"))?;
    let meta = read_header(&mut file).ok_or_else(|| internal("a part's header is damaged"))?;
    let size = file.metadata().map_err(|e| std_error(&e))?.len();
    if meta.len != piece.len || meta.sha256 != piece.sha256 || size != meta.file_len() {
        return Err(internal("a part is not the one the object lists"));
    }
    Ok(file)
}

/// One key of a list page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub key: String,
    pub meta: Meta,
}

/// A ListObjectsV2 page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListPage {
    pub contents: Vec<Listed>,
    pub prefixes: Vec<String>,
    pub truncated: bool,
    /// Where the next page starts, for `continuation-token`.
    pub next_token: Option<String>,
}

/// What a sweep removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Writes left in `tmp/`.
    pub tmp: usize,
    /// Uploads never completed or aborted.
    pub uploads: usize,
    /// Parts' folders no key names any more.
    pub parts: usize,
}

/// An object file opened: the file (after the header), what it says, and its parts' list.
struct Opened {
    file: File,
    meta: Meta,
    entries: Vec<Entry>,
}

/// The store: a data root and the buckets in it.
pub struct Store {
    root: OwnedFd,
    tmp: OwnedFd,
    uploads: OwnedFd,
    parts: OwnedFd,
    objects: OwnedFd,
    buckets: Vec<String>,
    part_min: u64,
    damaged: AtomicU64,
    /// Below 0 only while the first count is not done: what goes was not counted yet.
    used: AtomicI64,
}

impl Store {
    /// Opens (and makes, the first time) the layout under `root` for `buckets`.
    pub fn open(root: &Path, buckets: &[&str]) -> std::io::Result<Self> {
        let root: OwnedFd = File::open(root)?.into();
        let made = |name: &str| ensure_dir(&root, name).map_err(std::io::Error::from);
        let (tmp, uploads, parts, objects) = (made("tmp")?, made("uploads")?, made("parts")?, made("objects")?);
        for bucket in buckets {
            ensure_dir(&objects, bucket).map_err(std::io::Error::from)?;
        }
        Ok(Self {
            root,
            tmp,
            uploads,
            parts,
            objects,
            buckets: buckets.iter().map(|b| (*b).to_owned()).collect(),
            part_min: PART_MIN,
            damaged: AtomicU64::new(0),
            used: AtomicI64::new(0),
        })
    }

    /// The bytes of disk that objects, parts and open uploads take, in whole blocks; writes in
    /// progress (`tmp/`) are not in it. Right from the first [`Store::count`] on.
    pub fn used(&self) -> u64 {
        u64::try_from(self.used.load(Ordering::Relaxed)).unwrap_or(0)
    }

    /// Counts [`Store::used`] from the files. What comes or goes while it counts may be missed
    /// until the next time.
    pub fn count(&self) -> u64 {
        let used = [&self.objects, &self.uploads, &self.parts].into_iter().map(on_disk_below).sum();
        self.used.store(signed(used), Ordering::Relaxed);
        used
    }

    /// Takes the count from the process before, if that ended well: the time of its last sweep.
    /// The note goes as it is read, so that a crash leaves none and the files are counted.
    pub fn resume(&self) -> Option<i64> {
        let mut text = String::new();
        open_file(&self.root, NOTE).ok()?.take(256).read_to_string(&mut text).ok()?;
        rustix::fs::unlinkat(&self.root, NOTE, AtFlags::empty()).ok()?;
        let (used, swept) = parse_note(&text)?;
        self.used.store(signed(used), Ordering::Relaxed);
        Some(swept)
    }

    /// Leaves the count, and the time of the last sweep, to the next process. Not synced: what a
    /// power cut makes of the note is no note.
    pub fn leave(&self, swept: i64) {
        let Ok(name) = random_hex(16) else { return };
        let left = create_file(&self.tmp, &name).map_err(std::io::Error::from).and_then(|mut file| {
            file.write_all(note(self.used(), swept).as_bytes())?;
            rustix::fs::renameat(&self.tmp, name.as_str(), &self.root, NOTE)?;
            Ok(())
        });
        if left.is_err() {
            let _ = rustix::fs::unlinkat(&self.tmp, name.as_str(), AtFlags::empty());
        }
    }

    fn came(&self, bytes: u64) {
        self.used.fetch_add(signed(bytes), Ordering::Relaxed);
    }

    fn went(&self, bytes: u64) {
        self.used.fetch_sub(signed(bytes), Ordering::Relaxed);
    }

    /// Objects found with a damaged header since the store was opened (left out of lists, an
    /// error when read).
    pub fn damaged(&self) -> u64 {
        self.damaged.load(Ordering::Relaxed)
    }

    fn found_damaged(&self, bucket: &str, key: &str) {
        self.damaged.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(bucket, key, "a stored object's header is damaged");
    }

    fn bucket(&self, bucket: &str) -> Result<OwnedFd, S3Error> {
        if !self.buckets.iter().any(|b| b == bucket) {
            return Err(S3Error::new(Code::NoSuchBucket, "there is no such bucket"));
        }
        open_dir(&self.objects, bucket).map_err(io_error)
    }

    pub fn has_bucket(&self, bucket: &str) -> bool {
        self.buckets.iter().any(|b| b == bucket)
    }

    /// A new write; `algorithm` is the checksum the client named, if any, and `md5` whether it
    /// sent `Content-MD5`.
    pub fn writer(&self, algorithm: Option<Algorithm>, md5: bool) -> Result<Writer, S3Error> {
        let name = random_hex(16)?;
        let tmp = self.tmp.try_clone().map_err(|e| std_error(&e))?;
        let mut file = create_file(&self.tmp, &name).map_err(io_error)?;
        let header = file.write_all(&[0u8; HEADER]).map_err(|e| std_error(&e));
        // Its file goes with it from here on, also when there is no room for the header.
        let writer = Writer {
            file: Some(file),
            tmp,
            name,
            hasher: Hasher::new(algorithm, md5),
            sha256_named: algorithm == Some(Algorithm::Sha256),
        };
        header.map(|()| writer)
    }

    /// The parent directory of a key, made as needed (each new one synced into its parent).
    fn parent_of(&self, bucket: &str, key: &str, make: bool) -> Result<(OwnedFd, String), S3Error> {
        let mut dir = self.bucket(bucket)?;
        let (folders, name) = match key.rsplit_once('/') {
            Some((folders, name)) => (Some(folders), name),
            None => (None, key),
        };
        for segment in folders.into_iter().flat_map(|f| f.split('/')) {
            let next = if make { ensure_dir(&dir, &dir_name(segment)) } else { open_dir(&dir, &dir_name(segment)) };
            dir = next.map_err(|e| if e == Errno::NOENT { no_such_key() } else { io_error(e) })?;
        }
        Ok((dir, name.to_owned()))
    }

    /// Puts what `writer` wrote at `key`: header, sync, rename, sync of the directory. An object
    /// of parts that was at the key loses its parts' folder after that. With `only_new`, never over
    /// an object: of several at once, the kernel lets one through.
    fn place(&self, bucket: &str, key: &str, mut writer: Writer, meta: &Meta, only_new: bool) -> Result<(), S3Error> {
        let file = writer.file.as_ref().ok_or_else(|| internal("the write is closed"))?;
        file.write_all_at(&meta.encode(), 0).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        let size = on_disk(file);
        // A delete may take an empty folder away between making it and the rename: once more.
        let mut tries = 0;
        loop {
            let (dir, name) = self.parent_of(bucket, key, true)?;
            if only_new {
                // A second name for the file; the one in `tmp/` goes with the writer. (A rename that
                // replaces nothing is not known to every file system, a link is.)
                match rustix::fs::linkat(&writer.tmp, writer.name.as_str(), &dir, name.as_str(), AtFlags::empty()) {
                    Ok(()) => {
                        self.came(size);
                        return rustix::fs::fsync(&dir).map_err(io_error);
                    }
                    Err(Errno::NOENT) if tries < 3 => tries += 1,
                    Err(Errno::EXIST) => {
                        return Err(S3Error::new(Code::PreconditionFailed, "there is an object at this key already"));
                    }
                    Err(e) => return Err(io_error(e)),
                }
                continue;
            }
            let (old_size, old_upload) = replaced(&dir, &name);
            match rustix::fs::renameat(&writer.tmp, writer.name.as_str(), &dir, name.as_str()) {
                Ok(()) => {
                    writer.file = None;
                    self.came(size);
                    self.went(old_size);
                    rustix::fs::fsync(&dir).map_err(io_error)?;
                    if let Some(old) = old_upload
                        && Some(old) != meta.upload
                    {
                        self.went(remove_folder(&self.parts, &id_text(&old)));
                    }
                    return Ok(());
                }
                Err(Errno::NOENT) if tries < 3 => tries += 1,
                Err(Errno::ISDIR | Errno::NOTEMPTY | Errno::EXIST) => {
                    return Err(S3Error::new(Code::InvalidObjectName, "a key cannot also be a folder's name"));
                }
                Err(e) => return Err(io_error(e)),
            }
        }
    }

    /// Commits a write whose sums the caller has checked; with `only_new`, only where no object is.
    pub fn commit(
        &self,
        bucket: &str,
        key: &str,
        writer: Writer,
        content_type: Option<&str>,
        only_new: bool,
    ) -> Result<Meta, S3Error> {
        let sums = writer.sums();
        let meta = Meta {
            len: sums.len,
            sha256: sums.sha256,
            parts: 0,
            upload: None,
            checksum: sums.checksum,
            content_type: clean_content_type(content_type),
            modified: now(),
        };
        self.place(bucket, key, writer, &meta, only_new)?;
        Ok(meta)
    }

    fn open_object(&self, bucket: &str, key: &str) -> Result<Opened, S3Error> {
        let (dir, name) = self.parent_of(bucket, key, false)?;
        let mut file = open_file(&dir, &name).map_err(|e| match e {
            Errno::NOENT | Errno::ISDIR | Errno::NOTDIR | Errno::LOOP => no_such_key(),
            e => io_error(e),
        })?;
        let Some(meta) = read_header(&mut file) else {
            self.found_damaged(bucket, key);
            return Err(internal("a stored object's header is damaged"));
        };
        let size = file.metadata().map_err(|e| std_error(&e))?.len();
        if size != meta.file_len() {
            return Err(internal("a stored object's length is not the one written"));
        }
        let mut entries = Vec::new();
        if meta.parts > 0 {
            let mut list = vec![0u8; usize::from(meta.parts) * ENTRY + 4];
            file.read_exact(&mut list).map_err(|_| internal("a stored object's list of parts is short"))?;
            entries =
                decode_entries(&list, &meta).ok_or_else(|| internal("a stored object's list of parts is damaged"))?;
        }
        Ok(Opened { file, meta, entries })
    }

    pub fn head(&self, bucket: &str, key: &str) -> Result<Meta, S3Error> {
        self.open_object(bucket, key).map(|o| o.meta)
    }

    /// A read of `key`. Of an object of parts, the first [`OPEN_PARTS`] parts are opened now.
    pub fn read(&self, bucket: &str, key: &str) -> Result<Reader, S3Error> {
        let Opened { file, meta, entries } = self.open_object(bucket, key)?;
        let mut pieces = std::collections::VecDeque::new();
        let mut parts_dir = None;
        if meta.parts == 0 {
            pieces.push_back(Piece { file: Some(file), number: 0, len: meta.len, sha256: meta.sha256 });
        } else {
            let id = meta.upload.map(|u| id_text(&u)).unwrap_or_default();
            let dir = open_dir(&self.parts, &id).map_err(|_| internal("the parts of an object are gone"))?;
            for (i, e) in entries.into_iter().enumerate() {
                let mut piece = Piece { file: None, number: e.number, len: e.len, sha256: e.sha256 };
                if i < OPEN_PARTS {
                    let file = open_part(&dir, &piece)?;
                    piece.file = Some(file);
                }
                pieces.push_back(piece);
            }
            parts_dir = Some(dir);
        }
        let remaining = pieces.front().map_or(0, |p| p.len);
        Ok(Reader { meta, pieces, parts_dir, remaining, sha256: Sha256::new(), part: None })
    }

    /// Deletes `key` (a missing key is no error, as in S3) and the folders it leaves empty.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<(), S3Error> {
        self.delete_many(bucket, &[key]).pop().unwrap_or(Ok(()))
    }

    /// Deletes `keys`, each answered on its own. Each folder is synced once, at the end (a delete
    /// undone by a power cut is done again by the next retention); the parts' folders of objects
    /// of parts go after that.
    pub fn delete_many(&self, bucket: &str, keys: &[&str]) -> Vec<Result<(), S3Error>> {
        let root = match self.bucket(bucket) {
            Ok(dir) => dir,
            Err(e) => return keys.iter().map(|_| Err(e.clone())).collect(),
        };
        let mut dirty: BTreeMap<String, OwnedFd> = BTreeMap::new();
        let mut folders = Vec::new();
        let mut answers = Vec::with_capacity(keys.len());
        for key in keys {
            answers.push(self.unlink(&root, key, &mut dirty, &mut folders));
            if dirty.len() >= DIRTY_MAX {
                sync_all(&mut dirty);
            }
        }
        sync_all(&mut dirty);
        for id in folders {
            self.went(remove_folder(&self.parts, &id_text(&id)));
        }
        answers
    }

    /// Unlinks `key` and the folders it leaves empty, without syncing: the folders changed go to
    /// `dirty`, an object of parts' upload id to `folders`.
    fn unlink(
        &self,
        root: &OwnedFd,
        key: &str,
        dirty: &mut BTreeMap<String, OwnedFd>,
        folders: &mut Vec<[u8; 16]>,
    ) -> Result<(), S3Error> {
        let mut dirs = vec![root.try_clone().map_err(|e| std_error(&e))?];
        let (path, name) = match key.rsplit_once('/') {
            Some((path, name)) => (path.split('/').collect::<Vec<_>>(), name),
            None => (Vec::new(), key),
        };
        for segment in &path {
            let Some(parent) = dirs.last() else { return Ok(()) };
            match open_dir(parent, &dir_name(segment)) {
                Ok(dir) => dirs.push(dir),
                Err(Errno::NOENT) => return Ok(()),
                Err(e) => return Err(io_error(e)),
            }
        }
        let Some(last) = dirs.last() else { return Ok(()) };
        let (size, upload) = replaced(last, name);
        match rustix::fs::unlinkat(last, name, AtFlags::empty()) {
            Ok(()) => self.went(size),
            Err(Errno::NOENT | Errno::ISDIR) => return Ok(()),
            Err(e) => return Err(io_error(e)),
        }
        folders.extend(upload);
        let folder_key = |depth: usize| path.get(..depth).map(|p| p.join("/")).unwrap_or_default();
        if let Ok(fd) = last.try_clone() {
            dirty.insert(folder_key(path.len()), fd);
        }
        // Empty folders up to the bucket go too (a listing would show them as prefixes).
        for (depth, segment) in path.iter().enumerate().rev() {
            let Some(parent) = dirs.get(depth) else { break };
            match rustix::fs::unlinkat(parent, dir_name(segment).as_str(), AtFlags::REMOVEDIR) {
                Ok(()) => {
                    dirty.remove(&folder_key(depth + 1));
                    if let Ok(fd) = parent.try_clone() {
                        dirty.insert(folder_key(depth), fd);
                    }
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// A ListObjectsV2 page. `query` was checked by the request; the token is the last key or
    /// prefix of the page before, as written by this function.
    pub fn list(&self, bucket: &str, query: &ListQuery) -> Result<ListPage, S3Error> {
        let bucket_dir = self.bucket(bucket)?;
        let marker = match &query.continuation_token {
            Some(token) => {
                let not_ours = || S3Error::new(Code::InvalidArgument, "the continuation token is not ours");
                let bytes = data_encoding::BASE64URL_NOPAD.decode(token.as_bytes()).map_err(|_| not_ours())?;
                let text = String::from_utf8(bytes).map_err(|_| not_ours())?;
                check_prefix(&text).map_err(|_| not_ours())?;
                text
            }
            None => query.start_after.clone(),
        };
        let mut page = ListPage::default();
        if query.max_keys == 0 {
            return Ok(page);
        }
        // Down to the deepest folder the prefix names whole.
        let mut dir = bucket_dir;
        let mut base = String::new();
        if let Some((whole, _)) = query.prefix.rsplit_once('/') {
            for segment in whole.split('/') {
                match open_dir(&dir, &dir_name(segment)) {
                    Ok(next) => dir = next,
                    Err(Errno::NOENT | Errno::NOTDIR) => return Ok(page),
                    Err(e) => return Err(io_error(e)),
                }
                base.push_str(segment);
                base.push('/');
            }
        }
        let walk = Walk { store: self, bucket, query, marker: &marker, limit: usize::from(query.max_keys) };
        let mut last = None;
        walk.dir(&dir, &base, &mut page, &mut last)?;
        if page.truncated {
            page.next_token = last.map(|k: String| data_encoding::BASE64URL_NOPAD.encode(k.as_bytes()));
        }
        Ok(page)
    }

    /// Starts a multipart upload of `key`; its id.
    pub fn create_upload(&self, bucket: &str, key: &str) -> Result<String, S3Error> {
        self.bucket(bucket)?;
        let id = random_hex(16)?;
        let dir = ensure_dir(&self.uploads, &id).map_err(io_error)?;
        let mut file = create_file(&dir, "key").map_err(io_error)?;
        file.write_all(format!("{bucket}\n{key}\n{}\n", now()).as_bytes()).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        self.came(on_disk(&file));
        rustix::fs::fsync(&dir).map_err(io_error)?;
        Ok(id)
    }

    /// The upload's folder in `under` (`uploads/` or `parts/`), if it is `key`'s.
    fn upload_in(under: &OwnedFd, bucket: &str, key: &str, id: &str) -> Result<OwnedFd, S3Error> {
        if !upload_id_ok(id) {
            return Err(no_upload());
        }
        let dir = open_dir(under, id).map_err(|_| no_upload())?;
        let mut text = String::new();
        open_file(&dir, "key").map_err(|_| no_upload())?.read_to_string(&mut text).map_err(|_| no_upload())?;
        let mut lines = text.lines();
        if lines.next() != Some(bucket) || lines.next() != Some(key) {
            return Err(no_upload());
        }
        Ok(dir)
    }

    /// Commits a part of an upload (a part sent again replaces the one before); its ETag.
    pub fn commit_part(
        &self,
        bucket: &str,
        key: &str,
        id: &str,
        part: u16,
        mut writer: Writer,
    ) -> Result<String, S3Error> {
        let dir = Self::upload_in(&self.uploads, bucket, key, id)?;
        let sums = writer.sums();
        let meta = Meta {
            len: sums.len,
            sha256: sums.sha256,
            parts: 0,
            upload: None,
            checksum: sums.checksum,
            content_type: String::new(),
            modified: now(),
        };
        let file = writer.file.as_ref().ok_or_else(|| internal("the write is closed"))?;
        file.write_all_at(&meta.encode(), 0).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        let name = part_name(part);
        let (size, before) = (on_disk(file), on_disk_at(&dir, &name));
        rustix::fs::renameat(&writer.tmp, writer.name.as_str(), &dir, name.as_str()).map_err(|e| match e {
            Errno::NOENT => no_upload(),
            e => io_error(e),
        })?;
        writer.file = None;
        self.came(size);
        self.went(before);
        rustix::fs::fsync(&dir).map_err(io_error)?;
        Ok(meta.etag())
    }

    /// Completes an upload with the parts named, without copying a byte: the parts' folder moves
    /// to `parts/`, and the key gets the list. Asked again for the same upload and parts (an
    /// answer lost on the way), it answers the same.
    pub fn complete(&self, bucket: &str, key: &str, id: &str, parts: &[CompletePart]) -> Result<Meta, S3Error> {
        let Ok(dir) = Self::upload_in(&self.uploads, bucket, key, id) else {
            return self.completed(bucket, key, id, parts);
        };
        let upload = id_bytes(id).ok_or_else(no_upload)?;
        let mut entries = Vec::with_capacity(parts.len());
        for (i, part) in parts.iter().enumerate() {
            let invalid = || S3Error::new(Code::InvalidPart, "a part named was not uploaded");
            let mut file = open_file(&dir, &part_name(part.number)).map_err(|_| invalid())?;
            let meta = read_header(&mut file).ok_or_else(|| internal("a part's header is damaged"))?;
            if file.metadata().map_err(|e| std_error(&e))?.len() != meta.file_len() {
                return Err(internal("a part's length is not the one written"));
            }
            if etag_of(&meta.sha256) != part.etag {
                return Err(S3Error::new(Code::InvalidPart, "a part's ETag is not the one uploaded"));
            }
            if i + 1 < parts.len() && meta.len < self.part_min {
                return Err(S3Error::new(Code::EntityTooSmall, "every part but the last has at least 5 MiB"));
            }
            entries.push(Entry { number: part.number, len: meta.len, sha256: meta.sha256 });
        }
        let mut whole = Sha256::new();
        for e in &entries {
            whole.update(e.sha256);
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&whole.finalize());
        let meta = Meta {
            len: entries.iter().map(|e| e.len).sum(),
            sha256,
            parts: u16::try_from(entries.len()).map_err(|_| S3Error::new(Code::InvalidPart, "too many parts"))?,
            upload: Some(upload),
            checksum: None,
            content_type: clean_content_type(None),
            modified: now(),
        };
        // The parts not named go (S3 forgets them); a new entry also makes the folder young, so
        // the sweep leaves it a day.
        let named: Vec<String> = parts.iter().map(|p| part_name(p.number)).collect();
        for name in names(&dir) {
            if name.starts_with('p') && !named.contains(&name) {
                self.went(remove_file(&dir, &name));
            }
        }
        let _ = create_file(&dir, "complete");
        rustix::fs::fsync(&dir).map_err(io_error)?;
        rustix::fs::renameat(&self.uploads, id, &self.parts, id).map_err(|e| match e {
            Errno::NOENT => no_upload(),
            e => io_error(e),
        })?;
        rustix::fs::fsync(&self.parts).map_err(io_error)?;
        rustix::fs::fsync(&self.uploads).map_err(io_error)?;
        let placed = self.writer(None, false).and_then(|mut list| {
            list.write(&encode_entries(&entries))?;
            self.place(bucket, key, list, &meta, false)
        });
        if let Err(e) = placed {
            // Not placed (a folder of the key's name, a full disk): the upload is open again.
            let _ = rustix::fs::renameat(&self.parts, id, &self.uploads, id);
            return Err(e);
        }
        Ok(meta)
    }

    /// A completion asked again: the key names the upload and lists the same parts.
    fn completed(&self, bucket: &str, key: &str, id: &str, parts: &[CompletePart]) -> Result<Meta, S3Error> {
        Self::upload_in(&self.parts, bucket, key, id)?;
        let Opened { meta, entries, .. } = self.open_object(bucket, key).map_err(|_| no_upload())?;
        let same = meta.upload.is_some_and(|u| id_text(&u) == id)
            && entries.len() == parts.len()
            && entries.iter().zip(parts).all(|(e, p)| e.number == p.number && etag_of(&e.sha256) == p.etag);
        if same { Ok(meta) } else { Err(no_upload()) }
    }

    pub fn abort(&self, bucket: &str, key: &str, id: &str) -> Result<(), S3Error> {
        Self::upload_in(&self.uploads, bucket, key, id)?;
        self.went(remove_folder(&self.uploads, id));
        Ok(())
    }

    /// Removes writes left in `tmp/`, uploads left open by a crash or a client that went away, and
    /// parts' folders that no key names (a crash between the steps of a completion or a delete).
    pub fn sweep(&self, now: i64) -> Swept {
        let old = |fd: &OwnedFd, name: &str, age: i64| {
            rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| now - mtime(&st) > age)
        };
        let mut swept = Swept::default();
        for name in names(&self.tmp) {
            if old(&self.tmp, &name, TMP_MAX_AGE)
                && rustix::fs::unlinkat(&self.tmp, name.as_str(), AtFlags::empty()).is_ok()
            {
                swept.tmp += 1;
            }
        }
        let _ = rustix::fs::fsync(&self.tmp);
        for name in names(&self.uploads) {
            if upload_id_ok(&name) && old(&self.uploads, &name, UPLOAD_MAX_AGE) {
                self.went(remove_folder(&self.uploads, &name));
                swept.uploads += 1;
            }
        }
        for name in names(&self.parts) {
            if upload_id_ok(&name) && old(&self.parts, &name, UPLOAD_MAX_AGE) && !self.named(&name) {
                self.went(remove_folder(&self.parts, &name));
                swept.parts += 1;
            }
        }
        swept
    }

    /// Whether the key a parts' folder was uploaded for names it.
    fn named(&self, id: &str) -> bool {
        let Ok(dir) = open_dir(&self.parts, id) else { return false };
        let mut text = String::new();
        if open_file(&dir, "key").ok().and_then(|mut f| f.read_to_string(&mut text).ok()).is_none() {
            return false;
        }
        let mut lines = text.lines();
        let (Some(bucket), Some(key)) = (lines.next(), lines.next()) else { return false };
        if !self.has_bucket(bucket) {
            return false;
        }
        let Ok((parent, name)) = self.parent_of(bucket, key, false) else { return false };
        open_file(&parent, &name)
            .ok()
            .and_then(|mut f| read_header(&mut f))
            .and_then(|m| m.upload)
            .is_some_and(|u| id_text(&u) == id)
    }
}

/// Syncs the folders a delete changed and forgets them.
fn sync_all(dirty: &mut BTreeMap<String, OwnedFd>) {
    for fd in std::mem::take(dirty).into_values() {
        let _ = rustix::fs::fsync(&fd);
    }
}

/// Removes folder `name` in `parent` with the files in it, and syncs `parent`; the bytes that went.
fn remove_folder(parent: &OwnedFd, name: &str) -> u64 {
    let mut went = 0;
    if let Ok(dir) = open_dir(parent, name) {
        for file in names(&dir) {
            went += remove_file(&dir, &file);
        }
    }
    let _ = rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR);
    let _ = rustix::fs::fsync(parent);
    went
}

/// Removes file `name` in `dir`; the bytes that went.
fn remove_file(dir: &OwnedFd, name: &str) -> u64 {
    let size = on_disk_at(dir, name);
    if rustix::fs::unlinkat(dir, name, AtFlags::empty()).is_ok() { size } else { 0 }
}

fn blocks(stat: &rustix::fs::Stat) -> u64 {
    u64::try_from(stat.st_size).unwrap_or(0).next_multiple_of(BLOCK)
}

/// The bytes a file takes on disk.
fn on_disk(file: &File) -> u64 {
    rustix::fs::fstat(file).map_or(0, |stat| blocks(&stat))
}

fn on_disk_at(dir: &OwnedFd, name: &str) -> u64 {
    rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_or(0, |stat| blocks(&stat))
}

/// The bytes the files below `dir` take on disk.
fn on_disk_below(dir: &OwnedFd) -> u64 {
    let mut sum = 0;
    for name in names(dir) {
        let Ok(stat) = rustix::fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else { continue };
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            sum += open_dir(dir, &name).map_or(0, |below| on_disk_below(&below));
        } else {
            sum += blocks(&stat);
        }
    }
    sum
}

/// What a write to `name` in `dir`, or its delete, takes away: the bytes of the file there and,
/// for an object of parts, its upload's id.
fn replaced(dir: &OwnedFd, name: &str) -> (u64, Option<[u8; 16]>) {
    let Ok(mut file) = open_file(dir, name) else { return (0, None) };
    let size = on_disk(&file);
    (size, read_header(&mut file).and_then(|meta| meta.upload))
}

/// The names in a directory, without `.` and `..`.
fn names(dir: &OwnedFd) -> Vec<String> {
    let Ok(listing) = rustix::fs::Dir::read_from(dir) else { return Vec::new() };
    listing
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().ok().map(str::to_owned))
        .filter(|n| n != "." && n != "..")
        .collect()
}

/// A directory entry as a key's piece: an object by its name, a folder by its name and `/`.
fn entry_name(dir: &OwnedFd, entry: &rustix::fs::DirEntry) -> Result<Option<(String, bool)>, S3Error> {
    let Ok(name) = entry.file_name().to_str() else { return Ok(None) };
    if name == "." || name == ".." {
        return Ok(None);
    }
    let kind = match entry.file_type() {
        FileType::Unknown => match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => FileType::from_raw_mode(st.st_mode),
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(io_error(e)),
        },
        kind => kind,
    };
    Ok(match (kind, name.strip_suffix(DIR_MARK)) {
        (FileType::Directory, Some(segment)) => Some((format!("{segment}/"), true)),
        (FileType::RegularFile, None) => Some((name.to_owned(), false)),
        _ => None,
    })
}

/// One list page's walk through the folders, in byte order of the keys.
struct Walk<'a> {
    store: &'a Store,
    bucket: &'a str,
    query: &'a ListQuery,
    marker: &'a str,
    limit: usize,
}

impl Walk<'_> {
    fn full(&self, page: &ListPage) -> bool {
        page.contents.len() + page.prefixes.len() >= self.limit
    }

    /// Whether entry `name` (a folder ending in `/`) of the folder for `base` can hold a key of
    /// the page: the prefix allows it, and it is after the marker or (a folder) holds it.
    fn wanted(&self, base: &str, name: &str, folder: bool) -> bool {
        let key = format!("{base}{name}");
        let prefix = self.query.prefix.as_str();
        if !key.starts_with(prefix) && !(folder && prefix.starts_with(&key)) {
            return false;
        }
        key.as_str() > self.marker || (folder && self.marker.starts_with(&key))
    }

    /// The `keep` smallest wanted entries after `after`, in byte order (a folder sorts as its name
    /// and `/`), and whether more were left out. Reading the folder costs its size; what is kept
    /// costs the page.
    fn smallest(
        &self,
        dir: &OwnedFd,
        base: &str,
        after: Option<&str>,
        keep: usize,
    ) -> Result<(Vec<(String, bool)>, bool), S3Error> {
        let listing = rustix::fs::Dir::read_from(dir).map_err(io_error)?;
        let mut heap: BinaryHeap<(String, bool)> = BinaryHeap::with_capacity(keep + 1);
        let mut more = false;
        for entry in listing {
            let entry = entry.map_err(io_error)?;
            let Some((name, folder)) = entry_name(dir, &entry)? else { continue };
            if after.is_some_and(|a| name.as_str() <= a) || !self.wanted(base, &name, folder) {
                continue;
            }
            if heap.len() == keep {
                if heap.peek().is_some_and(|top| name < top.0) {
                    heap.pop();
                } else {
                    more = true;
                    continue;
                }
                more = true;
            }
            heap.push((name, folder));
        }
        Ok((heap.into_sorted_vec(), more))
    }

    /// Lists `dir`, whose keys start with `base`; `false` once the page is full.
    fn dir(&self, dir: &OwnedFd, base: &str, page: &mut ListPage, last: &mut Option<String>) -> Result<bool, S3Error> {
        let mut after: Option<String> = None;
        loop {
            let keep = self.limit.saturating_sub(page.contents.len() + page.prefixes.len()) + 1;
            let (entries, more) = self.smallest(dir, base, after.as_deref(), keep)?;
            for (name, folder) in &entries {
                if !self.entry(dir, base, name, *folder, page, last)? {
                    return Ok(false);
                }
            }
            if !more {
                return Ok(true);
            }
            after = entries.last().map(|(name, _)| name.clone());
        }
    }

    /// One entry of `dir`; `false` once the page is full.
    fn entry(
        &self,
        dir: &OwnedFd,
        base: &str,
        name: &str,
        folder: bool,
        page: &mut ListPage,
        last: &mut Option<String>,
    ) -> Result<bool, S3Error> {
        let key = format!("{base}{name}");
        if !folder {
            if self.full(page) {
                page.truncated = true;
                return Ok(false);
            }
            match read_meta(dir, name) {
                Ok(Some(meta)) => {
                    page.contents.push(Listed { key: key.clone(), meta });
                    *last = Some(key);
                }
                Ok(None) => {}
                Err(()) => self.store.found_damaged(self.bucket, &key),
            }
            return Ok(true);
        }
        let segment = name.trim_end_matches('/');
        let below = match open_dir(dir, &dir_name(segment)) {
            Ok(d) => d,
            Err(Errno::NOENT) => return Ok(true),
            Err(e) => return Err(io_error(e)),
        };
        if self.query.delimiter == "/" && key.starts_with(self.query.prefix.as_str()) {
            if key.as_str() > self.marker && holds_objects(&below)? {
                if self.full(page) {
                    page.truncated = true;
                    return Ok(false);
                }
                page.prefixes.push(key.clone());
                *last = Some(key);
            }
            return Ok(true);
        }
        self.dir(&below, &key, page, last)
    }
}

/// An object's header for a list: `None` when the file went meanwhile, `Err` when it is damaged.
fn read_meta(dir: &OwnedFd, name: &str) -> Result<Option<Meta>, ()> {
    let mut file = match open_file(dir, name) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(()),
    };
    read_header(&mut file).map(Some).ok_or(())
}

/// Whether a folder holds an object anywhere below (a folder left empty by a crash does not
/// show as a prefix). Stops at the first object, in whatever order the folder gives.
fn holds_objects(dir: &OwnedFd) -> Result<bool, S3Error> {
    let listing = rustix::fs::Dir::read_from(dir).map_err(io_error)?;
    let mut folders = Vec::new();
    for entry in listing {
        let entry = entry.map_err(io_error)?;
        match entry_name(dir, &entry)? {
            Some((_, false)) => return Ok(true),
            Some((name, true)) => folders.push(name),
            None => {}
        }
    }
    for name in folders {
        if let Ok(below) = open_dir(dir, &dir_name(name.trim_end_matches('/')))
            && holds_objects(&below)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn clean_content_type(content_type: Option<&str>) -> String {
    match content_type {
        Some(ct) if ct.len() <= CONTENT_TYPE_MAX && ct.bytes().all(|b| (0x20..0x7f).contains(&b)) => ct.to_owned(),
        _ => "binary/octet-stream".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use super::*;

    /// A data root of its own, removed after the test.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("oxarium-objects-{}", random_hex(8).unwrap()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn store(&self) -> Store {
            Store::open(&self.0, &["b"]).unwrap()
        }

        fn count(&self, folder: &str) -> usize {
            std::fs::read_dir(self.0.join(folder)).unwrap().count()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn put(store: &Store, key: &str, data: &[u8]) -> Meta {
        let mut w = store.writer(None, false).unwrap();
        w.write(data).unwrap();
        store.commit("b", key, w, Some("text/plain"), false).unwrap()
    }

    fn put_new(store: &Store, key: &str, data: &[u8]) -> Result<Meta, Code> {
        let mut w = store.writer(None, false).unwrap();
        w.write(data).unwrap();
        store.commit("b", key, w, None, true).map_err(|e| e.code)
    }

    fn get(store: &Store, key: &str) -> Result<Vec<u8>, S3Error> {
        rest(store.read("b", key)?)
    }

    fn rest(mut r: Reader) -> Result<Vec<u8>, S3Error> {
        let mut out = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn a_put_reads_back_and_a_damaged_object_is_refused() {
        let s = Scratch::new();
        let store = s.store();
        let key = "databases/x/wal_005/000000010000000000000003.lz4";
        let meta = put(&store, key, b"Welcome to Amazon S3.");
        assert_eq!(meta.len, 21);
        assert_eq!(meta.content_type, "text/plain");
        assert_eq!(meta.etag(), format!("\"{}\"", etag_of(&meta.sha256)));
        assert_eq!(get(&store, key).unwrap(), b"Welcome to Amazon S3.");
        assert_eq!(store.head("b", key).unwrap(), meta);
        assert_eq!(get(&store, "databases/x/nope").unwrap_err().code, Code::NoSuchKey);
        assert_eq!(get(&store, "databases").unwrap_err().code, Code::NoSuchKey);
        assert_eq!(store.read("c", key).err().map(|e| e.code), Some(Code::NoSuchBucket));
        assert_eq!(s.count("tmp"), 0);
        // One byte changed on disk: the read ends in an error before its last bytes.
        let path = s.0.join("objects/b/databases~/x~/wal_005~/000000010000000000000003.lz4");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER + 3] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let mut r = store.read("b", key).unwrap();
        let mut buf = [0u8; 21];
        assert_eq!(r.read(&mut buf).unwrap_err().code, Code::InternalError);
        // Cut short: refused when opened.
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(store.head("b", key).unwrap_err().code, Code::InternalError);
        assert_eq!(store.damaged(), 0, "a short file is not a damaged header");
        // A header changed: refused, counted, and left out of a list (not in silence).
        bytes[20] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(store.head("b", key).unwrap_err().code, Code::InternalError);
        assert_eq!(store.damaged(), 1);
        put(&store, "databases/x/wal_005/000000010000000000000004.lz4", b"next");
        let page = list(&store, "databases/", "", 1000, None);
        assert_eq!(page.contents.len(), 1);
        assert_eq!(store.damaged(), 2);
    }

    #[test]
    fn a_write_not_committed_leaves_nothing() {
        let s = Scratch::new();
        let store = s.store();
        let mut w = store.writer(None, false).unwrap();
        w.write(b"half").unwrap();
        assert_eq!(s.count("tmp"), 1);
        drop(w);
        assert_eq!(s.count("tmp"), 0);
        assert_eq!(get(&store, "half").unwrap_err().code, Code::NoSuchKey);
        // A crash's leftover goes after an hour.
        let w = store.writer(None, false).unwrap();
        std::mem::forget(w);
        assert_eq!(store.sweep(now()), Swept::default());
        assert_eq!(store.sweep(now() + TMP_MAX_AGE + 5), Swept { tmp: 1, ..Swept::default() });
        assert_eq!(s.count("tmp"), 0);
    }

    #[test]
    fn a_new_object_never_goes_over_one() {
        let s = Scratch::new();
        let store = s.store();
        let key = "databases/x/backup_reservations/basebackups_005/base_1.json";
        assert_eq!(put_new(&store, key, b"mine").unwrap().len, 4);
        let held = store.used();
        assert_eq!(put_new(&store, key, b"no, mine"), Err(Code::PreconditionFailed));
        assert_eq!((get(&store, key).unwrap(), store.used()), (b"mine".to_vec(), held));
        assert_eq!(s.count("tmp"), 0, "both writes are gone from tmp/");
        // Also not over an object of parts; and once it is deleted, the name is free again.
        let id = store.create_upload("b", "big").unwrap();
        let etag = part(&store, "big", &id, 1, b"a part");
        store.complete("b", "big", &id, &complete_parts(&[(1, &etag)])).unwrap();
        assert_eq!(put_new(&store, "big", b"small"), Err(Code::PreconditionFailed));
        assert_eq!(get(&store, "big").unwrap(), b"a part");
        store.delete("b", key).unwrap();
        put_new(&store, key, b"again").unwrap();
        assert_eq!(store.used(), store.count(), "counted as the others are");
        // Many at once: one of them, whole.
        let won: Vec<usize> = std::thread::scope(|threads| {
            let tries: Vec<_> = (0..16_usize)
                .map(|i| {
                    let store = &store;
                    threads.spawn(move || put_new(store, "a/race", &[u8::try_from(i).unwrap(); 5000]).map(|_| i))
                })
                .collect();
            tries.into_iter().filter_map(|t| t.join().unwrap().ok()).collect()
        });
        assert_eq!(won.len(), 1, "{won:?}");
        assert_eq!(get(&store, "a/race").unwrap(), [u8::try_from(won[0]).unwrap(); 5000]);
        assert_eq!((s.count("tmp"), store.used()), (0, store.count()));
    }

    #[test]
    fn an_object_and_a_folder_of_one_name_and_deletes_tidy_up() {
        let s = Scratch::new();
        let store = s.store();
        put(&store, "a", b"1");
        put(&store, "a/b/c", b"2");
        assert_eq!(get(&store, "a").unwrap(), b"1");
        assert_eq!(get(&store, "a/b/c").unwrap(), b"2");
        put(&store, "a", b"3");
        assert_eq!(get(&store, "a").unwrap(), b"3");
        store.delete("b", "a/b/c").unwrap();
        assert!(!s.0.join("objects/b/a~").exists(), "empty folders go");
        assert_eq!(get(&store, "a").unwrap(), b"3");
        store.delete("b", "a/b/c").unwrap();
        store.delete("b", "never/was").unwrap();
        store.delete("b", "a").unwrap();
        assert_eq!(get(&store, "a").unwrap_err().code, Code::NoSuchKey);
    }

    #[test]
    fn the_bytes_held_follow_every_file() {
        let s = Scratch::new();
        let store = s.store();
        let kept = |what: &str| {
            let kept = store.used();
            assert_eq!(kept, store.count(), "after {what}");
            kept
        };
        assert_eq!(kept("nothing"), 0);
        put(&store, "a/1", &[1; 100_000]);
        let one = kept("a put");
        assert!(one >= 100_000);
        put(&store, "a/2", &[2; 5000]);
        let two = kept("another");
        put(&store, "a/1", b"short");
        assert!(kept("an overwrite") < two);
        // An upload: its parts count as they come, one sent again only once, one not named goes.
        let id = store.create_upload("b", "big").unwrap();
        let before = kept("an upload begun");
        let e1 = part(&store, "big", &id, 1, &vec![3; PART_MIN as usize]);
        part(&store, "big", &id, 2, &[4; 300_000]);
        let e2 = part(&store, "big", &id, 2, &[5; 200_000]);
        part(&store, "big", &id, 3, &[6; 100_000]);
        assert!(kept("its parts") >= before + PART_MIN + 300_000);
        store.complete("b", "big", &id, &complete_parts(&[(1, &e1), (2, &e2)])).unwrap();
        let done = kept("its completion");
        assert!(done >= before + PART_MIN + 200_000);
        // Overwritten and deleted, its parts go too; an upload given up goes whole.
        put(&store, "big", b"small");
        assert!(kept("an overwrite of parts") < done - PART_MIN);
        let id = store.create_upload("b", "x").unwrap();
        part(&store, "x", &id, 1, &[7; 100_000]);
        store.abort("b", "x", &id).unwrap();
        kept("an abort");
        store.create_upload("b", "x").unwrap();
        store.sweep(now() + UPLOAD_MAX_AGE + 5);
        kept("a sweep");
        store.delete_many("b", &["a/1", "a/2", "big", "never"]);
        assert_eq!(kept("the deletes"), 0);
    }

    #[test]
    fn the_count_is_left_to_the_next_process_once() {
        let s = Scratch::new();
        let store = s.store();
        assert_eq!(store.resume(), None, "nobody was here");
        put(&store, "a", &[1; 10_000]);
        store.leave(1_766_600_000);
        assert_eq!(s.count("tmp"), 0);
        let next = s.store();
        assert_eq!(next.used(), 0);
        assert_eq!(next.resume(), Some(1_766_600_000));
        assert_eq!(next.used(), store.count());
        assert_eq!(next.resume(), None, "read once");
        // Cut short, changed, or empty: no note, and gone.
        let line = note(12_288, 1_766_600_000);
        for bad in [&line[..line.len() - 1], &line.replace("12288", "12289"), &line.replacen(' ', "  ", 1), ""] {
            std::fs::write(s.0.join(NOTE), bad).unwrap();
            assert_eq!(s.store().resume(), None, "{bad:?}");
            assert!(!s.0.join(NOTE).exists());
        }
        std::fs::write(s.0.join(NOTE), &line).unwrap();
        assert_eq!(s.store().resume(), Some(1_766_600_000));
    }

    #[test]
    fn a_delete_of_many_answers_each_and_tidies_once() {
        let s = Scratch::new();
        let store = s.store();
        for i in 0..150 {
            put(&store, &format!("w/{i:03}"), b"x");
        }
        put(&store, "k/deep/one", b"y");
        let mut keys: Vec<String> = (0..150).map(|i| format!("w/{i:03}")).collect();
        keys.push("k/deep/one".to_owned());
        keys.push("never".to_owned());
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let answers = store.delete_many("b", &refs);
        assert_eq!(answers.len(), 152);
        assert!(answers.iter().all(Result::is_ok));
        assert_eq!(s.count("objects/b"), 0, "every folder left empty went");
        let other = store.delete_many("c", &["a", "b"]);
        assert!(other.iter().all(|a| a.as_ref().err().map(|e| e.code) == Some(Code::NoSuchBucket)));
    }

    fn list(store: &Store, prefix: &str, delimiter: &str, max_keys: u16, token: Option<String>) -> ListPage {
        let query = ListQuery {
            prefix: prefix.to_owned(),
            delimiter: delimiter.to_owned(),
            max_keys,
            continuation_token: token,
            ..ListQuery::default()
        };
        store.list("b", &query).unwrap()
    }

    /// Every page of a list, joined: keys and prefixes.
    fn list_all(store: &Store, prefix: &str, delimiter: &str, max_keys: u16) -> (Vec<String>, Vec<String>) {
        let (mut keys, mut prefixes, mut token) = (Vec::new(), Vec::new(), None);
        loop {
            let page = list(store, prefix, delimiter, max_keys, token);
            assert!(page.contents.len() + page.prefixes.len() <= usize::from(max_keys));
            keys.extend(page.contents.iter().map(|l| l.key.clone()));
            prefixes.extend(page.prefixes.clone());
            if !page.truncated {
                return (keys, prefixes);
            }
            token = page.next_token;
        }
    }

    #[test]
    fn lists_are_in_byte_order_with_prefixes_and_pages() {
        let s = Scratch::new();
        let store = s.store();
        for key in ["a/b", "a-c", "a", "b/x/y", "b/z", "a.b/1"] {
            put(&store, key, key.as_bytes());
        }
        let all = list(&store, "", "", 1000, None);
        let keys: Vec<&str> = all.contents.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(keys, ["a", "a-c", "a.b/1", "a/b", "b/x/y", "b/z"]);
        assert!(!all.truncated);
        assert_eq!(all.contents[0].meta.len, 1);
        let top = list(&store, "", "/", 1000, None);
        assert_eq!(top.contents.iter().map(|l| l.key.as_str()).collect::<Vec<_>>(), ["a", "a-c"]);
        assert_eq!(top.prefixes, ["a.b/", "a/", "b/"]);
        let inside = list(&store, "b/", "/", 1000, None);
        assert_eq!((inside.contents.len(), inside.prefixes.clone()), (1, vec!["b/x/".to_owned()]));
        assert_eq!(list(&store, "a", "", 1000, None).contents.len(), 4);
        assert_eq!(list(&store, "nope/", "", 1000, None), ListPage::default());
        assert_eq!(list_all(&store, "", "", 2).0, keys);
        let bad = ListQuery { continuation_token: Some("!!".to_owned()), max_keys: 5, ..ListQuery::default() };
        assert_eq!(store.list("b", &bad).unwrap_err().code, Code::InvalidArgument);
    }

    #[test]
    fn a_big_folder_is_listed_a_page_at_a_time() {
        let s = Scratch::new();
        let store = s.store();
        let mut want = Vec::new();
        for i in (0..400).rev() {
            let key = format!("wal_005/{i:024X}.lz4");
            put(&store, &key, b"w");
            want.push(key);
        }
        want.sort();
        // Folders left empty by a crash between the smallest names: skipped, the page still fills.
        for i in 0..30 {
            std::fs::create_dir(s.0.join(format!("objects/b/wal_005~/{i:024X}.a~"))).unwrap();
        }
        for page in [1, 7, 100, 1000] {
            assert_eq!(list_all(&store, "wal_005/", "", page).0, want, "pages of {page}");
            assert_eq!(list_all(&store, "wal_005/", "/", page), (want.clone(), Vec::new()), "pages of {page}");
        }
        let after = ListQuery {
            prefix: "wal_005/".to_owned(),
            start_after: want[199].clone(),
            max_keys: 3,
            ..ListQuery::default()
        };
        let page = store.list("b", &after).unwrap();
        assert_eq!(page.contents.iter().map(|l| &l.key).collect::<Vec<_>>(), want[200..203].iter().collect::<Vec<_>>());
    }

    fn part(store: &Store, key: &str, id: &str, n: u16, data: &[u8]) -> String {
        let mut w = store.writer(Some(Algorithm::Crc32), false).unwrap();
        w.write(data).unwrap();
        store.commit_part("b", key, id, n, w).unwrap()
    }

    fn complete_parts(etags: &[(u16, &str)]) -> Vec<CompletePart> {
        etags.iter().map(|(n, e)| CompletePart { number: *n, etag: e.trim_matches('"').to_owned() }).collect()
    }

    #[test]
    fn multipart_uploads_complete_without_copying() {
        let s = Scratch::new();
        let store = s.store();
        let key = "basebackups_005/base_1/tar_partitions/part_1.tar";
        let id = store.create_upload("b", key).unwrap();
        assert!(upload_id_ok(&id));
        let big: Vec<u8> = (0..PART_MIN).map(|i| (i % 251) as u8).collect();
        let e1 = part(&store, key, &id, 1, &big);
        let e2 = part(&store, key, &id, 2, b"tail");
        let mut tail_sha = [0u8; 32];
        tail_sha.copy_from_slice(&Sha256::digest(b"tail"));
        assert_eq!(e2, format!("\"{}\"", etag_of(&tail_sha)));
        // The wrong key, the wrong ETag, a missing part, a small part before the last.
        let only_first = complete_parts(&[(1, &e1)]);
        assert_eq!(store.complete("b", "other", &id, &only_first).unwrap_err().code, Code::NoSuchUpload);
        let wrong = complete_parts(&[(1, &e1), (2, "00000000000000000000000000000000")]);
        assert_eq!(store.complete("b", key, &id, &wrong).unwrap_err().code, Code::InvalidPart);
        let missing = complete_parts(&[(1, &e1), (4, &e1)]);
        assert_eq!(store.complete("b", key, &id, &missing).unwrap_err().code, Code::InvalidPart);
        let e3 = part(&store, key, &id, 3, &big);
        let small_first = complete_parts(&[(2, &e2), (3, &e3)]);
        assert_eq!(store.complete("b", key, &id, &small_first).unwrap_err().code, Code::EntityTooSmall);
        let named = complete_parts(&[(1, &e1), (2, &e2)]);
        let meta = store.complete("b", key, &id, &named).unwrap();
        assert_eq!(meta.len, PART_MIN + 4);
        assert!(meta.etag().ends_with("-2\""));
        let mut whole = big.clone();
        whole.extend_from_slice(b"tail");
        assert_eq!(get(&store, key).unwrap(), whole);
        assert_eq!(store.head("b", key).unwrap(), meta);
        // No byte copied: the key's file is the header and the list, the parts stayed where they
        // were written, the part not named went.
        let at_key = s.0.join("objects/b/basebackups_005~/base_1~/tar_partitions~/part_1.tar");
        assert_eq!(std::fs::metadata(&at_key).unwrap().len(), (HEADER + 2 * ENTRY + 4) as u64);
        let folder = s.0.join("parts").join(&id);
        assert!(folder.join("p00001").exists() && folder.join("p00002").exists() && !folder.join("p00003").exists());
        assert_eq!(s.count("uploads"), 0);
        assert_eq!(s.count("tmp"), 0);
        // Asked again (the answer got lost): the same answer; other parts: no such upload.
        assert_eq!(store.complete("b", key, &id, &named), Ok(meta.clone()));
        assert_eq!(store.complete("b", key, &id, &only_first).unwrap_err().code, Code::NoSuchUpload);
        assert_eq!(store.abort("b", key, &id).unwrap_err().code, Code::NoSuchUpload);
        // A part changed on disk: the read stops before handing out that part's last bytes.
        let p2 = folder.join("p00002");
        let mut bytes = std::fs::read(&p2).unwrap();
        bytes[HEADER] ^= 1;
        std::fs::write(&p2, &bytes).unwrap();
        assert_eq!(get(&store, key).unwrap_err().code, Code::InternalError);
        bytes[HEADER] ^= 1;
        std::fs::write(&p2, &bytes).unwrap();
        // A read open when the key is overwritten goes on with the parts it opened.
        let mut reading = store.read("b", key).unwrap();
        put(&store, key, b"single");
        assert!(!folder.exists(), "the overwritten object's parts went");
        let mut got = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = reading.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, whole);
        assert_eq!(get(&store, key).unwrap(), b"single");
        // Deleting an object of parts takes its folder too; an aborted upload leaves nothing.
        let id2 = store.create_upload("b", key).unwrap();
        let only = part(&store, key, &id2, 1, b"x");
        store.complete("b", key, &id2, &complete_parts(&[(1, &only)])).unwrap();
        assert_eq!(s.count("parts"), 1);
        store.delete("b", key).unwrap();
        assert_eq!(s.count("parts"), 0);
        let id3 = store.create_upload("b", key).unwrap();
        part(&store, key, &id3, 1, b"x");
        store.abort("b", key, &id3).unwrap();
        assert_eq!(s.count("uploads"), 0);
        assert_eq!(store.abort("b", key, "../../objects").unwrap_err().code, Code::NoSuchUpload);
        // An upload left open goes after a day; so does a parts' folder no key names.
        store.create_upload("b", key).unwrap();
        std::fs::create_dir(s.0.join("parts/0123456789abcdef0123456789abcdef")).unwrap();
        let later = now() + UPLOAD_MAX_AGE + 5;
        assert_eq!(store.sweep(later), Swept { tmp: 0, uploads: 1, parts: 1 });
    }

    #[test]
    fn a_read_opens_the_first_parts_at_once_and_the_rest_later() {
        let s = Scratch::new();
        let mut store = s.store();
        store.part_min = 1;
        let key = "many";
        let id = store.create_upload("b", key).unwrap();
        let count = OPEN_PARTS as u16 + 6;
        let mut etags = Vec::new();
        let mut whole = Vec::new();
        for n in 1..=count {
            let data = vec![n as u8; usize::from(n)];
            etags.push((n, part(&store, key, &id, n, &data)));
            whole.extend_from_slice(&data);
        }
        let named: Vec<(u16, &str)> = etags.iter().map(|(n, e)| (*n, e.as_str())).collect();
        store.complete("b", key, &id, &complete_parts(&named)).unwrap();
        assert_eq!(get(&store, key).unwrap(), whole);
        // Some of its bytes: of one part, of all of them, of the last one only.
        let end = whole.len();
        for (from, to) in [(0, 1), (0, end), (1, 3), (1, 4), (7, 900), (end - 200, end), (end - 1, end), (5, 5)] {
            let part = store.read("b", key).unwrap().only(from as u64, (to - from) as u64).unwrap();
            assert!(rest(part).unwrap() == whole[from..to], "{from} to {to}");
        }
        // A late part gone: the read fails when it reaches it, after the first ones came whole.
        let reader = store.read("b", key).unwrap();
        assert_eq!(reader.pieces.iter().filter(|p| p.file.is_some()).count(), OPEN_PARTS);
        std::fs::remove_file(s.0.join("parts").join(&id).join(part_name(count))).unwrap();
        assert_eq!(get(&store, key).unwrap_err().code, Code::InternalError);
    }

    /// A small random generator (splitmix64): a failing seed repeats.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
    }

    /// Writes `data` as an upload of 1 to 3 parts (the store's smallest part must be 1 byte).
    fn put_parts(store: &Store, key: &str, data: &[u8], rng: &mut Rng) -> Meta {
        let id = store.create_upload("b", key).unwrap();
        let count = 1 + rng.below(3).min(data.len());
        let mut cuts: Vec<usize> = (1..count).map(|_| 1 + rng.below(data.len().max(2) - 1)).collect();
        cuts.sort_unstable();
        cuts.dedup();
        let mut etags = Vec::new();
        let mut start = 0;
        for (i, end) in cuts.into_iter().chain([data.len()]).enumerate() {
            let number = i as u16 + 1;
            etags.push((number, part(store, key, &id, number, &data[start..end])));
            start = end;
        }
        let named: Vec<(u16, &str)> = etags.iter().map(|(n, e)| (*n, e.as_str())).collect();
        store.complete("b", key, &id, &complete_parts(&named)).unwrap()
    }

    /// What S3 answers for a list, from a map of keys.
    fn model_list(
        model: &BTreeMap<String, Vec<u8>>,
        prefix: &str,
        delimiter: &str,
        marker: &str,
        limit: usize,
    ) -> (Vec<String>, Vec<String>, bool) {
        let mut items: Vec<(String, bool)> = Vec::new();
        for key in model.keys().filter(|k| k.starts_with(prefix)) {
            let rest = &key[prefix.len()..];
            let item = match rest.find('/') {
                Some(i) if delimiter == "/" => (format!("{prefix}{}", &rest[..=i]), true),
                _ => (key.clone(), false),
            };
            if items.last() != Some(&item) {
                items.push(item);
            }
        }
        let after: Vec<_> = items.into_iter().filter(|(k, _)| k.as_str() > marker).collect();
        let page = &after[..after.len().min(limit)];
        let keys = page.iter().filter(|(_, p)| !p).map(|(k, _)| k.clone()).collect();
        let prefixes = page.iter().filter(|(_, p)| *p).map(|(k, _)| k.clone()).collect();
        (keys, prefixes, after.len() > limit)
    }

    #[test]
    fn random_operations_match_a_map() {
        const SEGMENTS: [&str; 5] = ["a", "b", "a-c", "a.b", "z"];
        for seed in 0..60u64 {
            let s = Scratch::new();
            let mut store = s.store();
            store.part_min = 1;
            let mut rng = Rng(seed);
            let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let mut of_parts: BTreeSet<String> = BTreeSet::new();
            let key_of = |rng: &mut Rng| {
                let depth = 1 + rng.below(3);
                (0..depth).map(|_| rng.pick(&SEGMENTS)).collect::<Vec<_>>().join("/")
            };
            for step in 0..40 {
                let key = key_of(&mut rng);
                match rng.below(12) {
                    0..=2 => {
                        let data = vec![rng.next() as u8; rng.below(40)];
                        put(&store, &key, &data);
                        of_parts.remove(&key);
                        model.insert(key, data);
                    }
                    3 | 4 => {
                        let data: Vec<u8> = (0..1 + rng.below(40)).map(|_| rng.next() as u8).collect();
                        put_parts(&store, &key, &data, &mut rng);
                        of_parts.insert(key.clone());
                        model.insert(key, data);
                    }
                    5 => {
                        store.delete("b", &key).unwrap();
                        of_parts.remove(&key);
                        model.remove(&key);
                    }
                    6 => {
                        let other = key_of(&mut rng);
                        let answers = store.delete_many("b", &[key.as_str(), other.as_str()]);
                        assert!(answers.iter().all(Result::is_ok));
                        for k in [&key, &other] {
                            of_parts.remove(k);
                            model.remove(k);
                        }
                    }
                    7 => {
                        let got = get(&store, &key).ok();
                        assert_eq!(got.as_ref(), model.get(&key), "seed {seed} step {step} get {key}");
                    }
                    _ => {
                        let prefixes = ["", "a", "a/", "a-", "a/b", "z/", "a.b/a/", "b/z"];
                        let prefix = rng.pick(&prefixes);
                        let delimiter = if rng.below(2) == 0 { "" } else { "/" };
                        let limit = 1 + rng.below(4);
                        let (mut keys, mut prefixes_seen, mut token, mut marker) =
                            (Vec::new(), Vec::new(), None, String::new());
                        let (mut want_keys, mut want_prefixes) = (Vec::new(), Vec::new());
                        loop {
                            let page = list(&store, prefix, delimiter, limit as u16, token.clone());
                            let (k, p, more) = model_list(&model, prefix, delimiter, &marker, limit);
                            assert_eq!(page.truncated, more, "seed {seed} step {step} list {prefix:?} {delimiter:?}");
                            keys.extend(page.contents.iter().map(|l| l.key.clone()));
                            prefixes_seen.extend(page.prefixes.clone());
                            want_keys.extend(k.clone());
                            want_prefixes.extend(p.clone());
                            if !more {
                                break;
                            }
                            marker = k.iter().chain(p.iter()).max().cloned().unwrap_or_default();
                            token = page.next_token;
                        }
                        assert_eq!(keys, want_keys, "seed {seed} step {step} keys {prefix:?} {delimiter:?}");
                        assert_eq!(
                            prefixes_seen, want_prefixes,
                            "seed {seed} step {step} prefixes {prefix:?} {delimiter:?}"
                        );
                    }
                }
            }
            for (key, data) in &model {
                assert_eq!(&get(&store, key).unwrap(), data, "seed {seed} end {key}");
            }
            assert_eq!(s.count("tmp"), 0, "seed {seed}");
            assert_eq!(s.count("uploads"), 0, "seed {seed}");
            assert_eq!(s.count("parts"), of_parts.len(), "seed {seed}: one parts' folder an object of parts");
        }
    }

    // ---------------------------------------------------------------- kill -9

    const CRASH_DIR: &str = "OXARIUM_STORE_CRASH_DIR";
    const CRASH_SEED: &str = "OXARIUM_STORE_CRASH_SEED";
    const CRASH_KEYS: [&str; 6] = ["a", "a/b", "a/b/c", "wal_005/1", "wal_005/2", "base/part_1.tar"];

    /// What version `v` of `key` holds: its length and bytes come from the key and the version.
    fn content(key: &str, v: u64) -> Vec<u8> {
        let mut rng = Rng(v ^ key
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)));
        let len = 1 + rng.below(3000);
        (0..len).map(|_| rng.next() as u8).collect()
    }

    /// Not a test of its own: the writer `a_killed_writer_leaves_whole_objects_or_none` starts and
    /// kills. Says `start <op> <keys> <version>` before each operation and `ok` after it.
    #[test]
    #[ignore = "run by a_killed_writer_leaves_whole_objects_or_none"]
    fn crash_child() {
        let (Some(dir), Some(seed)) = (std::env::var_os(CRASH_DIR), std::env::var(CRASH_SEED).ok()) else { return };
        let seed: u64 = seed.parse().unwrap();
        let mut store = Store::open(Path::new(&dir), &["b"]).unwrap();
        store.part_min = 1;
        let mut rng = Rng(seed);
        let mut out = std::io::stdout().lock();
        // The test runner's `test … ` has no line end yet: the first operation gets a line of its own.
        writeln!(out).unwrap();
        for i in 0.. {
            let v = seed * 1_000_000 + i;
            let key = rng.pick(&CRASH_KEYS);
            let op = match rng.below(10) {
                0..=3 => "put",
                4..=6 => "parts",
                7 | 8 => "delete",
                _ => "delete2",
            };
            let other = rng.pick(&CRASH_KEYS);
            let keys = if op == "delete2" { format!("{key},{other}") } else { key.to_owned() };
            writeln!(out, "start {op} {keys} {v}").unwrap();
            out.flush().unwrap();
            let data = content(key, v);
            match op {
                "put" => {
                    put(&store, key, &data);
                }
                "parts" => {
                    put_parts(&store, key, &data, &mut rng);
                }
                "delete" => store.delete("b", key).unwrap(),
                _ => assert!(store.delete_many("b", &[key, other]).iter().all(Result::is_ok)),
            }
            writeln!(out, "ok").unwrap();
            out.flush().unwrap();
        }
    }

    #[test]
    fn a_killed_writer_leaves_whole_objects_or_none() {
        let s = Scratch::new();
        // Each key's version as the acknowledged operations left it (`None`: deleted or never).
        let mut model: BTreeMap<&str, Option<u64>> = CRASH_KEYS.iter().map(|k| (*k, None)).collect();
        let mut acknowledged = 0;
        for round in 1..=8u64 {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "objects::store::tests::crash_child", "--ignored", "--nocapture", "--test-threads=1"])
                .env(CRASH_DIR, &s.0)
                .env(CRASH_SEED, round.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let lines =
                std::thread::spawn(move || BufReader::new(stdout).lines().map_while(Result::ok).collect::<Vec<_>>());
            std::thread::sleep(Duration::from_millis(60 + 37 * round));
            child.kill().unwrap();
            child.wait().unwrap();
            // The operations acknowledged change the model; the one cut by the kill may or may not.
            let mut cut: Option<(String, Vec<String>, u64)> = None;
            let mut next = round * 1_000_000;
            for line in lines.join().unwrap() {
                if let Some(rest) = line.strip_prefix("start ") {
                    let parts: Vec<&str> = rest.split(' ').collect();
                    let keys = parts[1].split(',').map(str::to_owned).collect();
                    let v = parts[2].parse().unwrap();
                    assert_eq!(v, next, "round {round}: an operation of the writer was not read");
                    next += 1;
                    cut = Some((parts[0].to_owned(), keys, v));
                } else if line == "ok"
                    && let Some((op, keys, v)) = cut.take()
                {
                    acknowledged += 1;
                    for key in keys {
                        let slot = model.get_mut(key.as_str()).unwrap();
                        *slot = if op.starts_with("delete") { None } else { Some(v) };
                    }
                }
            }
            let store = s.store();
            for key in CRASH_KEYS {
                let mut allowed = vec![model[key]];
                if let Some((op, keys, v)) = &cut
                    && keys.iter().any(|k| k == key)
                {
                    allowed.push(if op.starts_with("delete") { None } else { Some(*v) });
                }
                let found = match get(&store, key) {
                    Ok(bytes) => {
                        let v = allowed.iter().flatten().find(|v| content(key, **v) == bytes);
                        Some(*v.unwrap_or_else(|| panic!("round {round}: {key} holds bytes of no version")))
                    }
                    Err(e) if e.code == Code::NoSuchKey => None,
                    Err(e) => panic!("round {round}: {key}: {e:?}"),
                };
                assert!(allowed.contains(&found), "round {round}: {key} is {found:?}, not one of {allowed:?}");
                model.insert(key, found);
            }
            // What the kill left behind goes with a sweep; a parts' folder stays for each object of
            // parts.
            store.sweep(now() + UPLOAD_MAX_AGE + 5);
            assert_eq!(s.count("tmp"), 0, "round {round}");
            assert_eq!(s.count("uploads"), 0, "round {round}");
            let of_parts = CRASH_KEYS.iter().filter(|k| store.head("b", k).is_ok_and(|m| m.parts > 0)).count();
            assert_eq!(s.count("parts"), of_parts, "round {round}");
            let listed = list_all(&store, "", "", 1000).0;
            let present: Vec<String> =
                model.iter().filter(|(_, v)| v.is_some()).map(|(k, _)| (*k).to_owned()).collect();
            assert_eq!(listed, present, "round {round}");
        }
        assert!(acknowledged > 8, "the writer got far enough to be killed in the middle ({acknowledged})");
    }
}
