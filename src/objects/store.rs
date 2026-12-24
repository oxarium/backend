//! Objects on the local file system: written to `tmp/`, synced, renamed into place, the directory
//! synced; read back with their SHA-256 checked before the last byte is handed out.
//!
//! Layout under the data root: `objects/<bucket>/<key>` with a key's parts as directories named
//! `<part>~` (`~` is never in a key, so `a` the object and `a/` the folder live side by side),
//! `tmp/` for writes in progress and `uploads/<id>/` for multipart uploads. Every path is opened
//! with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` below the root, one part at a time.
//!
//! An object file starts with a header of [`HEADER`] bytes (length, SHA-256, MD5, the client's
//! checksum, the content type, the time, a CRC of the header), then the bytes. The header is
//! written before the file is synced and renamed, so a key shows a whole object or none, on any
//! file system (no extended attributes needed).

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;

use md5::Md5;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::checksum::{Algorithm, Expected, Hasher, Sums};
use super::error::{Code, S3Error};
use super::keys::check_prefix;
use super::request::{ListQuery, upload_id_ok};
use super::xml::CompletePart;

/// The bytes before an object's own.
pub const HEADER: usize = 256;
const MAGIC: &[u8; 8] = b"OXOBJ\x01\n\0";
/// The smallest part of a multipart upload but the last (S3's rule).
pub const PART_MIN: u64 = 5 << 20;
/// What a directory for a key's part is named after: never in a key.
const DIR_MARK: char = '~';
const CONTENT_TYPE_MAX: usize = 127;
/// A write left in `tmp/` this long, or an upload this long, is a crash's leftover.
pub const TMP_MAX_AGE: i64 = 60 * 60;
pub const UPLOAD_MAX_AGE: i64 = 24 * 60 * 60;
const COPY_BUFFER: usize = 1 << 20;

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

/// What a stored object says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub len: u64,
    pub sha256: [u8; 32],
    /// The MD5 of the bytes, or of the parts' MD5s for a multipart object.
    pub md5: [u8; 16],
    /// 0 for a single PUT, the number of parts for a multipart object.
    pub parts: u16,
    pub checksum: Option<Expected>,
    pub content_type: String,
    /// Unix seconds.
    pub modified: i64,
}

impl Meta {
    /// S3's ETag: the MD5 in hex, with `-<parts>` for a multipart object, in quotes.
    pub fn etag(&self) -> String {
        let hex = data_encoding::HEXLOWER.encode(&self.md5);
        if self.parts == 0 { format!("\"{hex}\"") } else { format!("\"{hex}-{}\"", self.parts) }
    }

    fn encode(&self) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..8].copy_from_slice(MAGIC);
        h[8..16].copy_from_slice(&self.len.to_le_bytes());
        h[16..48].copy_from_slice(&self.sha256);
        h[48..64].copy_from_slice(&self.md5);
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
        let n = usize::from(h[108]);
        Some(Meta {
            len: u64::from_le_bytes(word(8..16)?),
            sha256: h.get(16..48)?.try_into().ok()?,
            md5: h.get(48..64)?.try_into().ok()?,
            modified: i64::from_le_bytes(word(64..72)?),
            checksum,
            parts: u16::from_le_bytes(h.get(106..108)?.try_into().ok()?),
            content_type: String::from_utf8(h.get(109..109 + n)?.to_vec()).ok()?,
        })
    }
}

static HEADER_CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);

fn crc32(data: &[u8]) -> u32 {
    HEADER_CRC.checksum(data)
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

const BENEATH: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS).union(ResolveFlags::NO_MAGICLINKS);

fn open_dir(parent: impl AsFd, name: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(parent, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty(), BENEATH)
}

fn open_file(parent: impl AsFd, name: &str) -> Result<File, Errno> {
    rustix::fs::openat2(parent, name, OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty(), BENEATH)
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

/// An object being read: its bytes, checked against the SHA-256 it was written with.
pub struct Reader {
    file: File,
    meta: Meta,
    remaining: u64,
    sha256: Sha256,
}

impl Reader {
    pub fn meta(&self) -> &Meta {
        &self.meta
    }

    /// The next bytes into `buf`; 0 at the end. The last bytes come only after the whole object
    /// matched its SHA-256: a damaged object ends in an error, never in wrong bytes taken as right.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, S3Error> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = usize::try_from(self.remaining).unwrap_or(usize::MAX).min(buf.len());
        let slice = buf.get_mut(..want).unwrap_or_default();
        self.file.read_exact(slice).map_err(|_| internal("a stored object is shorter than it says"))?;
        self.sha256.update(&*slice);
        self.remaining -= want as u64;
        if self.remaining == 0 {
            let got = std::mem::take(&mut self.sha256).finalize();
            if !bool::from(got.as_slice().ct_eq(&self.meta.sha256)) {
                return Err(internal("a stored object does not match its SHA-256"));
            }
        }
        Ok(want)
    }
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

/// The store: a data root and the buckets in it.
pub struct Store {
    tmp: OwnedFd,
    uploads: OwnedFd,
    objects: OwnedFd,
    buckets: Vec<String>,
}

impl Store {
    /// Opens (and makes, the first time) the layout under `root` for `buckets`.
    pub fn open(root: &Path, buckets: &[&str]) -> std::io::Result<Self> {
        let root: OwnedFd = File::open(root)?.into();
        let made = |name: &str| ensure_dir(&root, name).map_err(std::io::Error::from);
        let (tmp, uploads, objects) = (made("tmp")?, made("uploads")?, made("objects")?);
        for bucket in buckets {
            ensure_dir(&objects, bucket).map_err(std::io::Error::from)?;
        }
        Ok(Self { tmp, uploads, objects, buckets: buckets.iter().map(|b| (*b).to_owned()).collect() })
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

    /// A new write; `algorithm` is the checksum the client named, if any.
    pub fn writer(&self, algorithm: Option<Algorithm>) -> Result<Writer, S3Error> {
        let name = random_hex(16)?;
        let fd = rustix::fs::openat2(
            &self.tmp,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            BENEATH,
        )
        .map_err(io_error)?;
        let mut file = File::from(fd);
        file.write_all(&[0u8; HEADER]).map_err(|e| std_error(&e))?;
        let tmp = self.tmp.try_clone().map_err(|e| std_error(&e))?;
        Ok(Writer {
            file: Some(file),
            tmp,
            name,
            hasher: Hasher::new(algorithm),
            sha256_named: algorithm == Some(Algorithm::Sha256),
        })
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

    /// Puts what `writer` wrote at `key`: header, sync, rename, sync of the directory. `parts` is
    /// set for a multipart object (with `md5` the MD5 of the parts' MD5s).
    fn place(&self, bucket: &str, key: &str, mut writer: Writer, meta: &Meta) -> Result<(), S3Error> {
        let file = writer.file.as_ref().ok_or_else(|| internal("the write is closed"))?;
        file.write_all_at(&meta.encode(), 0).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        // A delete may take an empty folder away between making it and the rename: once more.
        let mut tries = 0;
        loop {
            let (dir, name) = self.parent_of(bucket, key, true)?;
            match rustix::fs::renameat(&writer.tmp, writer.name.as_str(), &dir, name.as_str()) {
                Ok(()) => {
                    writer.file = None;
                    return rustix::fs::fsync(&dir).map_err(io_error);
                }
                Err(Errno::NOENT) if tries < 3 => tries += 1,
                Err(Errno::ISDIR | Errno::NOTEMPTY | Errno::EXIST) => {
                    return Err(S3Error::new(Code::InvalidObjectName, "a key cannot also be a folder's name"));
                }
                Err(e) => return Err(io_error(e)),
            }
        }
    }

    /// Commits a write whose sums the caller has checked.
    pub fn commit(&self, bucket: &str, key: &str, writer: Writer, content_type: Option<&str>) -> Result<Meta, S3Error> {
        let sums = writer.sums();
        let meta = Meta {
            len: sums.len,
            sha256: sums.sha256,
            md5: sums.md5,
            parts: 0,
            checksum: sums.checksum,
            content_type: clean_content_type(content_type),
            modified: now(),
        };
        self.place(bucket, key, writer, &meta)?;
        Ok(meta)
    }

    fn open_object(&self, bucket: &str, key: &str) -> Result<(File, Meta), S3Error> {
        let (dir, name) = self.parent_of(bucket, key, false)?;
        let mut file = open_file(&dir, &name).map_err(|e| match e {
            Errno::NOENT | Errno::ISDIR | Errno::NOTDIR | Errno::LOOP => no_such_key(),
            e => io_error(e),
        })?;
        let mut header = [0u8; HEADER];
        file.read_exact(&mut header).map_err(|_| internal("a stored object has no header"))?;
        let meta = Meta::decode(&header).ok_or_else(|| internal("a stored object's header is damaged"))?;
        let size = file.metadata().map_err(|e| std_error(&e))?.len();
        if size != HEADER as u64 + meta.len {
            return Err(internal("a stored object's length is not the one written"));
        }
        Ok((file, meta))
    }

    pub fn head(&self, bucket: &str, key: &str) -> Result<Meta, S3Error> {
        self.open_object(bucket, key).map(|(_, meta)| meta)
    }

    pub fn read(&self, bucket: &str, key: &str) -> Result<Reader, S3Error> {
        let (file, meta) = self.open_object(bucket, key)?;
        Ok(Reader { file, remaining: meta.len, meta, sha256: Sha256::new() })
    }

    /// Deletes `key` (a missing key is no error, as in S3) and the folders it leaves empty.
    pub fn delete(&self, bucket: &str, key: &str) -> Result<(), S3Error> {
        let mut dirs = vec![self.bucket(bucket)?];
        let (folders, name) = match key.rsplit_once('/') {
            Some((folders, name)) => (folders.split('/').collect::<Vec<_>>(), name),
            None => (Vec::new(), key),
        };
        for segment in &folders {
            let Some(parent) = dirs.last() else { return Ok(()) };
            match open_dir(parent, &dir_name(segment)) {
                Ok(dir) => dirs.push(dir),
                Err(Errno::NOENT) => return Ok(()),
                Err(e) => return Err(io_error(e)),
            }
        }
        let Some(last) = dirs.last() else { return Ok(()) };
        match rustix::fs::unlinkat(last, name, AtFlags::empty()) {
            Ok(()) => rustix::fs::fsync(last).map_err(io_error)?,
            Err(Errno::NOENT | Errno::ISDIR) => return Ok(()),
            Err(e) => return Err(io_error(e)),
        }
        // Empty folders up to the bucket go too (a listing would show them as prefixes).
        for (depth, segment) in folders.iter().enumerate().rev() {
            let Some(parent) = dirs.get(depth) else { break };
            match rustix::fs::unlinkat(parent, dir_name(segment).as_str(), AtFlags::REMOVEDIR) {
                Ok(()) => rustix::fs::fsync(parent).map_err(io_error)?,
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
                let bytes = data_encoding::BASE64URL_NOPAD
                    .decode(token.as_bytes())
                    .map_err(|_| S3Error::new(Code::InvalidArgument, "the continuation token is not ours"))?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| S3Error::new(Code::InvalidArgument, "the continuation token is not ours"))?;
                check_prefix(&text)
                    .map_err(|_| S3Error::new(Code::InvalidArgument, "the continuation token is not ours"))?;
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
        let walk = Walk { query, marker: &marker, limit: usize::from(query.max_keys) };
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
        let fd = rustix::fs::openat2(
            &dir,
            "key",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            BENEATH,
        )
        .map_err(io_error)?;
        let mut file = File::from(fd);
        file.write_all(format!("{bucket}\n{key}\n{}\n", now()).as_bytes()).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        rustix::fs::fsync(&dir).map_err(io_error)?;
        Ok(id)
    }

    /// The upload's folder, if it is `key`'s.
    fn upload(&self, bucket: &str, key: &str, id: &str) -> Result<OwnedFd, S3Error> {
        let no_upload = || S3Error::new(Code::NoSuchUpload, "there is no such upload");
        if !upload_id_ok(id) {
            return Err(no_upload());
        }
        let dir = open_dir(&self.uploads, id).map_err(|_| no_upload())?;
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
        let dir = self.upload(bucket, key, id)?;
        let sums = writer.sums();
        let meta = Meta {
            len: sums.len,
            sha256: sums.sha256,
            md5: sums.md5,
            parts: 0,
            checksum: sums.checksum,
            content_type: String::new(),
            modified: now(),
        };
        let file = writer.file.as_ref().ok_or_else(|| internal("the write is closed"))?;
        file.write_all_at(&meta.encode(), 0).map_err(|e| std_error(&e))?;
        file.sync_all().map_err(|e| std_error(&e))?;
        let name = format!("p{part:05}");
        rustix::fs::renameat(&writer.tmp, writer.name.as_str(), &dir, name.as_str()).map_err(io_error)?;
        writer.file = None;
        rustix::fs::fsync(&dir).map_err(io_error)?;
        Ok(meta.etag())
    }

    /// Joins the parts named into the object, checks each part's bytes on the way, and removes
    /// the upload.
    pub fn complete(&self, bucket: &str, key: &str, id: &str, parts: &[CompletePart]) -> Result<Meta, S3Error> {
        let dir = self.upload(bucket, key, id)?;
        let mut writer = self.writer(None)?;
        let mut md5s = Md5::new();
        let mut buffer = vec![0u8; COPY_BUFFER];
        for (i, part) in parts.iter().enumerate() {
            let file = open_file(&dir, &format!("p{:05}", part.number))
                .map_err(|_| S3Error::new(Code::InvalidPart, "a part named was not uploaded"))?;
            let mut reader = part_reader(file)?;
            if data_encoding::HEXLOWER.encode(&reader.meta.md5) != part.etag {
                return Err(S3Error::new(Code::InvalidPart, "a part's ETag is not the one uploaded"));
            }
            if i + 1 < parts.len() && reader.meta.len < PART_MIN {
                return Err(S3Error::new(Code::EntityTooSmall, "every part but the last has at least 5 MiB"));
            }
            md5s.update(reader.meta.md5);
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                writer.write(buffer.get(..n).unwrap_or_default())?;
            }
        }
        let sums = writer.sums();
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&md5s.finalize());
        let meta = Meta {
            len: sums.len,
            sha256: sums.sha256,
            md5,
            parts: u16::try_from(parts.len()).unwrap_or(u16::MAX),
            checksum: None,
            content_type: String::new(),
            modified: now(),
        };
        self.place(bucket, key, writer, &meta)?;
        remove_upload(&self.uploads, id);
        Ok(meta)
    }

    pub fn abort(&self, bucket: &str, key: &str, id: &str) -> Result<(), S3Error> {
        self.upload(bucket, key, id)?;
        remove_upload(&self.uploads, id);
        Ok(())
    }

    /// Removes writes left in `tmp/` and uploads left open by a crash or a client that went away;
    /// how many of each.
    pub fn sweep(&self, now: i64) -> (usize, usize) {
        let old = |fd: &OwnedFd, name: &str, age: i64| {
            rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|st| now - mtime(&st) > age)
        };
        let mut tmps = 0;
        for name in names(&self.tmp) {
            if old(&self.tmp, &name, TMP_MAX_AGE)
                && rustix::fs::unlinkat(&self.tmp, name.as_str(), AtFlags::empty()).is_ok()
            {
                tmps += 1;
            }
        }
        let mut uploads = 0;
        for name in names(&self.uploads) {
            if upload_id_ok(&name) && old(&self.uploads, &name, UPLOAD_MAX_AGE) {
                remove_upload(&self.uploads, &name);
                uploads += 1;
            }
        }
        let _ = rustix::fs::fsync(&self.tmp);
        (tmps, uploads)
    }
}

fn part_reader(mut file: File) -> Result<Reader, S3Error> {
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header).map_err(|_| internal("a part has no header"))?;
    let meta = Meta::decode(&header).ok_or_else(|| internal("a part's header is damaged"))?;
    Ok(Reader { file, remaining: meta.len, meta, sha256: Sha256::new() })
}

fn remove_upload(uploads: &OwnedFd, id: &str) {
    if let Ok(dir) = open_dir(uploads, id) {
        for name in names(&dir) {
            let _ = rustix::fs::unlinkat(&dir, name.as_str(), AtFlags::empty());
        }
    }
    let _ = rustix::fs::unlinkat(uploads, id, AtFlags::REMOVEDIR);
    let _ = rustix::fs::fsync(uploads);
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

/// A directory's entries as keys: objects by their name, folders by their name and `/`.
fn entries(dir: &OwnedFd) -> Result<Vec<(String, bool)>, S3Error> {
    let listing = rustix::fs::Dir::read_from(dir).map_err(io_error)?;
    let mut out = Vec::new();
    for entry in listing {
        let entry = entry.map_err(io_error)?;
        let Ok(name) = entry.file_name().to_str() else { continue };
        if name == "." || name == ".." {
            continue;
        }
        let kind = match entry.file_type() {
            FileType::Unknown => rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|st| FileType::from_raw_mode(st.st_mode))
                .map_err(io_error)?,
            kind => kind,
        };
        match (kind, name.strip_suffix(DIR_MARK)) {
            (FileType::Directory, Some(segment)) => out.push((format!("{segment}/"), true)),
            (FileType::RegularFile, None) => out.push((name.to_owned(), false)),
            _ => {}
        }
    }
    // Byte order of whole keys: a folder sorts as its name and `/`.
    out.sort();
    Ok(out)
}

/// One list page's walk through the folders, in byte order of the keys.
struct Walk<'a> {
    query: &'a ListQuery,
    marker: &'a str,
    limit: usize,
}

impl Walk<'_> {
    fn full(&self, page: &ListPage) -> bool {
        page.contents.len() + page.prefixes.len() >= self.limit
    }

    /// Lists `dir`, whose keys start with `base`; `false` once the page is full.
    fn dir(&self, dir: &OwnedFd, base: &str, page: &mut ListPage, last: &mut Option<String>) -> Result<bool, S3Error> {
        let prefix = self.query.prefix.as_str();
        for (name, folder) in entries(dir)? {
            let key = format!("{base}{name}");
            // Only keys the prefix allows: the key starts with it, or (a folder) it goes on inside.
            let inside = key.starts_with(prefix);
            if !inside && !(folder && prefix.starts_with(&key)) {
                continue;
            }
            if !folder {
                if key.as_str() > self.marker {
                    if self.full(page) {
                        page.truncated = true;
                        return Ok(false);
                    }
                    if let Some(meta) = read_meta(dir, &name) {
                        page.contents.push(Listed { key: key.clone(), meta });
                        *last = Some(key);
                    }
                }
                continue;
            }
            // Every key below starts with `key`: all before the marker when `key` sorts before
            // it and is not where it lies.
            if key.as_str() < self.marker && !self.marker.starts_with(&key) {
                continue;
            }
            let segment = name.trim_end_matches('/');
            let below = match open_dir(dir, &dir_name(segment)) {
                Ok(d) => d,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(io_error(e)),
            };
            let rolled = self.query.delimiter == "/" && inside;
            if rolled {
                if key.as_str() > self.marker && holds_objects(&below)? {
                    if self.full(page) {
                        page.truncated = true;
                        return Ok(false);
                    }
                    page.prefixes.push(key.clone());
                    *last = Some(key);
                }
                continue;
            }
            if !self.dir(&below, &key, page, last)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn read_meta(dir: &OwnedFd, name: &str) -> Option<Meta> {
    let mut file = open_file(dir, name).ok()?;
    let mut header = [0u8; HEADER];
    file.read_exact(&mut header).ok()?;
    Meta::decode(&header)
}

/// Whether a folder holds an object anywhere below (a folder left empty by a crash does not
/// show as a prefix).
fn holds_objects(dir: &OwnedFd) -> Result<bool, S3Error> {
    for (name, folder) in entries(dir)? {
        if !folder {
            return Ok(true);
        }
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
    use std::collections::BTreeMap;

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
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn put(store: &Store, key: &str, data: &[u8]) -> Meta {
        let mut w = store.writer(None).unwrap();
        w.write(data).unwrap();
        store.commit("b", key, w, Some("text/plain")).unwrap()
    }

    fn get(store: &Store, key: &str) -> Result<Vec<u8>, S3Error> {
        let mut r = store.read("b", key)?;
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

    fn tmp_count(scratch: &Scratch) -> usize {
        std::fs::read_dir(scratch.0.join("tmp")).unwrap().count()
    }

    #[test]
    fn a_put_reads_back_and_a_damaged_object_is_refused() {
        let s = Scratch::new();
        let store = s.store();
        let meta = put(&store, "databases/x/wal_005/000000010000000000000003.lz4", b"Welcome to Amazon S3.");
        assert_eq!(meta.len, 21);
        assert_eq!(meta.content_type, "text/plain");
        assert_eq!(meta.etag(), format!("\"{}\"", data_encoding::HEXLOWER.encode(&meta.md5)));
        let key = "databases/x/wal_005/000000010000000000000003.lz4";
        assert_eq!(get(&store, key).unwrap(), b"Welcome to Amazon S3.");
        assert_eq!(store.head("b", key).unwrap(), meta);
        assert_eq!(get(&store, "databases/x/nope").unwrap_err().code, Code::NoSuchKey);
        assert_eq!(get(&store, "databases").unwrap_err().code, Code::NoSuchKey);
        assert_eq!(store.read("c", key).err().map(|e| e.code), Some(Code::NoSuchBucket));
        assert_eq!(tmp_count(&s), 0);
        // One byte changed on disk: the read ends in an error before its last bytes.
        let path = s.0.join("objects/b/databases~/x~/wal_005~/000000010000000000000003.lz4");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER + 3] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let mut r = store.read("b", key).unwrap();
        let mut buf = [0u8; 21];
        assert_eq!(r.read(&mut buf).unwrap_err().code, Code::InternalError);
        // Cut short, or a header changed: refused when opened.
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(store.head("b", key).unwrap_err().code, Code::InternalError);
        bytes[20] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(store.head("b", key).unwrap_err().code, Code::InternalError);
    }

    #[test]
    fn a_write_not_committed_leaves_nothing() {
        let s = Scratch::new();
        let store = s.store();
        let mut w = store.writer(None).unwrap();
        w.write(b"half").unwrap();
        assert_eq!(tmp_count(&s), 1);
        drop(w);
        assert_eq!(tmp_count(&s), 0);
        assert_eq!(get(&store, "half").unwrap_err().code, Code::NoSuchKey);
        // A crash's leftover goes after an hour.
        let w = store.writer(None).unwrap();
        std::mem::forget(w);
        assert_eq!(store.sweep(now()), (0, 0));
        assert_eq!(store.sweep(now() + TMP_MAX_AGE + 5), (1, 0));
        assert_eq!(tmp_count(&s), 0);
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
        // Pages of two, joined, are the whole.
        let mut seen = Vec::new();
        let mut token = None;
        loop {
            let page = list(&store, "", "", 2, token);
            seen.extend(page.contents.iter().map(|l| l.key.clone()));
            if !page.truncated {
                break;
            }
            token = page.next_token;
        }
        assert_eq!(seen, keys);
        let bad = ListQuery { continuation_token: Some("!!".to_owned()), max_keys: 5, ..ListQuery::default() };
        assert_eq!(store.list("b", &bad).unwrap_err().code, Code::InvalidArgument);
    }

    fn part(store: &Store, key: &str, id: &str, n: u16, data: &[u8]) -> String {
        let mut w = store.writer(Some(Algorithm::Crc32)).unwrap();
        w.write(data).unwrap();
        store.commit_part("b", key, id, n, w).unwrap()
    }

    fn complete_parts(etags: &[(u16, &str)]) -> Vec<CompletePart> {
        etags.iter().map(|(n, e)| CompletePart { number: *n, etag: e.trim_matches('"').to_owned() }).collect()
    }

    #[test]
    fn multipart_uploads() {
        let s = Scratch::new();
        let store = s.store();
        let key = "basebackups_005/base_1/tar_partitions/part_1.tar";
        let id = store.create_upload("b", key).unwrap();
        assert!(upload_id_ok(&id));
        let big: Vec<u8> = (0..PART_MIN).map(|i| (i % 251) as u8).collect();
        let e1 = part(&store, key, &id, 1, &big);
        let e2 = part(&store, key, &id, 2, b"tail");
        // The wrong key, the wrong ETag, a small part before the last.
        assert_eq!(
            store.complete("b", "other", &id, &complete_parts(&[(1, &e1)])).unwrap_err().code,
            Code::NoSuchUpload
        );
        let wrong = complete_parts(&[(1, &e1), (2, "00000000000000000000000000000000")]);
        assert_eq!(store.complete("b", key, &id, &wrong).unwrap_err().code, Code::InvalidPart);
        let missing = complete_parts(&[(1, &e1), (4, &e1)]);
        assert_eq!(store.complete("b", key, &id, &missing).unwrap_err().code, Code::InvalidPart);
        let e3 = part(&store, key, &id, 3, &big);
        let small_first = complete_parts(&[(2, &e2), (3, &e3)]);
        assert_eq!(store.complete("b", key, &id, &small_first).unwrap_err().code, Code::EntityTooSmall);
        let meta = store.complete("b", key, &id, &complete_parts(&[(1, &e1), (2, &e2)])).unwrap();
        assert_eq!(meta.len, PART_MIN + 4);
        assert!(meta.etag().ends_with("-2\""));
        let mut whole = big.clone();
        whole.extend_from_slice(b"tail");
        assert_eq!(get(&store, key).unwrap(), whole);
        // The upload is gone; a second one is aborted.
        assert_eq!(store.abort("b", key, &id).unwrap_err().code, Code::NoSuchUpload);
        let id2 = store.create_upload("b", key).unwrap();
        part(&store, key, &id2, 1, b"x");
        store.abort("b", key, &id2).unwrap();
        assert!(std::fs::read_dir(s.0.join("uploads")).unwrap().next().is_none());
        assert_eq!(tmp_count(&s), 0);
        assert_eq!(store.abort("b", key, "../../objects").unwrap_err().code, Code::NoSuchUpload);
        // An upload left open goes after a day.
        store.create_upload("b", key).unwrap();
        assert_eq!(store.sweep(now() + UPLOAD_MAX_AGE + 5), (0, 1));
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
            let store = s.store();
            let mut rng = Rng(seed);
            let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            for step in 0..40 {
                let depth = 1 + rng.below(3);
                let key = (0..depth).map(|_| rng.pick(&SEGMENTS)).collect::<Vec<_>>().join("/");
                match rng.below(10) {
                    0..=3 => {
                        let data = vec![rng.next() as u8; rng.below(40)];
                        put(&store, &key, &data);
                        model.insert(key, data);
                    }
                    4 | 5 => {
                        store.delete("b", &key).unwrap();
                        model.remove(&key);
                    }
                    6 => {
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
            assert_eq!(tmp_count(&s), 0);
        }
    }
}
