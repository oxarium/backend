//! Object keys (what may be named) and key ids (who may name what).
//!
//! There is no key table. A key id names its scope, and its secret is recomputed from one root
//! secret: `hex(HMAC-SHA256(root, "key/" + id))`. The control plane's id reaches the whole bucket;
//! a database's id (`db-<uuid>`) reaches only `databases/<uuid>/`, so a database that is taken
//! over cannot touch another's backups. One restored from another database's backups gets
//! `db-<uuid>.from-<source>`: its own prefix, and the source's to read. The backups of an app's
//! disks have an id of their own as well (`app-<uuid>`, by their set), which reaches
//! `apps/<uuid>/`. Nobody can make such an id for himself: its secret needs the root.

use uuid::Uuid;

use super::error::{Code, S3Error};
use super::sigv4::hmac_sha256;

/// The longest key S3 takes, in bytes.
pub const KEY_MAX: usize = 1024;
/// The most parts a key has: a list without a delimiter holds one open folder a part, and two
/// lists of keys 512 folders deep would hold a thousand.
pub const PARTS_MAX: usize = 16;
/// The longest part between two slashes: a file name on disk, and with the folder's mark (`~`)
/// still within the 255 bytes a name may have.
pub const SEGMENT_MAX: usize = 254;
/// The control plane's key id.
pub const CONTROL_ID: &str = "oxarium-control";
/// The one bucket of a server's own storage.
pub const BUCKET: &str = "oxarium-backups";
/// Where the builds put their results, and how large one may be (compressed).
pub const ARTIFACTS: &str = "artifacts/";
pub const ARTIFACTS_MAX: u64 = 2 << 20;
/// Where the backups of the apps' disks are.
pub const APPS: &str = "apps/";
const DATABASE_PREFIX: &str = "db-";
const APP_PREFIX: &str = "app-";
const SOURCE_MARK: &str = ".from-";

/// Who a key id belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Principal {
    /// The control plane: the whole bucket.
    Control,
    /// One database's WAL-G: only `databases/<id>/`.
    Database(Uuid),
    /// A database made from another's backups: its own prefix, and `databases/<from>/` to read.
    Restored { id: Uuid, from: Uuid },
    /// The backups of one app's disks: only `apps/<set>/`.
    App(Uuid),
}

fn prefix_of(id: &Uuid) -> String {
    format!("databases/{}/", id.hyphenated())
}

/// What a set of backups of an app's disks lies under.
pub fn app_prefix(set: &Uuid) -> String {
    format!("{APPS}{}/", set.hyphenated())
}

/// Only the one spelling we hand out: lowercase, hyphenated.
fn plain_uuid(text: &str) -> Option<Uuid> {
    Uuid::try_parse(text).ok().filter(|id| id.hyphenated().to_string() == text)
}

impl Principal {
    /// The principal a key id names; `None` for an id that is not one of ours.
    pub fn from_key_id(id: &str) -> Option<Self> {
        if id == CONTROL_ID {
            return Some(Principal::Control);
        }
        if let Some(set) = id.strip_prefix(APP_PREFIX) {
            return plain_uuid(set).map(Principal::App);
        }
        let rest = id.strip_prefix(DATABASE_PREFIX)?;
        match rest.split_once(SOURCE_MARK) {
            None => plain_uuid(rest).map(Principal::Database),
            Some((id, from)) => Some(Principal::Restored { id: plain_uuid(id)?, from: plain_uuid(from)? }),
        }
    }

    pub fn key_id(&self) -> String {
        match self {
            Principal::Control => CONTROL_ID.to_owned(),
            Principal::Database(id) => format!("{DATABASE_PREFIX}{}", id.hyphenated()),
            Principal::Restored { id, from } => {
                format!("{DATABASE_PREFIX}{}{SOURCE_MARK}{}", id.hyphenated(), from.hyphenated())
            }
            Principal::App(set) => format!("{APP_PREFIX}{}", set.hyphenated()),
        }
    }

    /// Whether this principal may write or delete `key` (a valid key).
    pub fn may_write(&self, key: &str) -> bool {
        match self {
            Principal::Control => true,
            Principal::Database(id) | Principal::Restored { id, .. } => key.starts_with(&prefix_of(id)),
            Principal::App(set) => key.starts_with(&app_prefix(set)),
        }
    }

    /// Whether this principal may read `key`, or list under it: only inside what it reaches.
    pub fn may_read(&self, key: &str) -> bool {
        self.may_write(key) || matches!(self, Principal::Restored { from, .. } if key.starts_with(&prefix_of(from)))
    }
}

/// The root secret every key's secret is derived from.
#[derive(Clone)]
pub struct Root([u8; 32]);

impl std::fmt::Debug for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Root(..)")
    }
}

impl Root {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// `STORAGE_ROOT_SECRET`: 64 hex digits.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = data_encoding::HEXLOWER_PERMISSIVE.decode(text.as_bytes()).ok()?;
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }

    /// The root in a file of its own, on one line; why not, if it is not there.
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("no root secret: {}: {e}", path.display()))?;
        if text.trim().is_empty() {
            return Err(format!("no root secret: {} is empty", path.display()));
        }
        Self::from_hex(text.strip_suffix('\n').unwrap_or(&text))
            .ok_or_else(|| format!("no root secret: {} is not one line of 64 hex digits", path.display()))
    }

    /// The secret of a key id, whether or not the id is ours: for an id that is not, a secret
    /// nobody holds, so an unknown id costs the same work as a wrong signature and fails the same.
    pub fn secret_for(&self, key_id: &str) -> String {
        data_encoding::HEXLOWER.encode(&hmac_sha256(&self.0, &[b"key/", key_id.as_bytes()]))
    }
}

/// Checks an object key: at most 1 024 bytes, only `A-Z a-z 0-9 . _ -` and `/`, no empty, `.` or
/// `..` part, no part over 254 bytes, at most 16 parts. Every key our clients write fits (uuids, WAL file names,
/// `base_…/tar_partitions/part_1.tar.lz4`, `….ndjson.zst`); the rule keeps a key a plain path.
pub fn check_key(key: &str) -> Result<(), S3Error> {
    if key.is_empty() || key.len() > KEY_MAX {
        return Err(S3Error::new(Code::InvalidObjectName, "a key has 1 to 1024 bytes"));
    }
    if key.split('/').count() > PARTS_MAX {
        return Err(S3Error::new(Code::InvalidObjectName, "a key has at most 16 parts"));
    }
    for segment in key.split('/') {
        check_segment(segment)?;
    }
    Ok(())
}

fn check_segment(segment: &str) -> Result<(), S3Error> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(S3Error::new(Code::InvalidObjectName, "a key has no empty, . or .. part"));
    }
    if segment.len() > SEGMENT_MAX {
        return Err(S3Error::new(Code::InvalidObjectName, "a part of a key has at most 254 bytes"));
    }
    if !segment.bytes().all(key_byte) {
        return Err(S3Error::new(Code::InvalidObjectName, "a key has only letters, digits, . _ - and /"));
    }
    Ok(())
}

fn key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// Checks a list prefix or a key to start after: empty, or whole parts followed by the start of
/// one (which may be cut anywhere, even to `.`, which longer names start with).
pub fn check_prefix(prefix: &str) -> Result<(), S3Error> {
    let bad = || S3Error::new(Code::InvalidArgument, "a prefix is the start of a key");
    if prefix.len() > KEY_MAX || prefix.split('/').count() > PARTS_MAX {
        return Err(bad());
    }
    let (whole, partial) = match prefix.rsplit_once('/') {
        Some((whole, partial)) => (Some(whole), partial),
        None => (None, prefix),
    };
    for segment in whole.into_iter().flat_map(|w| w.split('/')) {
        check_segment(segment).map_err(|_| bad())?;
    }
    if partial.len() > SEGMENT_MAX || !partial.bytes().all(key_byte) {
        return Err(bad());
    }
    Ok(())
}

/// Checks a list delimiter: only `/` (all our clients) or none.
pub fn check_delimiter(delimiter: &str) -> Result<(), S3Error> {
    match delimiter {
        "" | "/" => Ok(()),
        _ => Err(S3Error::new(Code::NotImplemented, "the only delimiter is /")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f";
    const SOURCE: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e90";

    #[test]
    fn the_root_is_one_line_of_its_own_file() {
        let path = std::env::temp_dir().join(format!("oxarium-root-{}", Uuid::now_v7()));
        let line = "00ff".repeat(16);
        let refused = |text: Option<&str>| {
            match text {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap_or_default(),
            }
            let why = Root::from_file(&path).unwrap_err();
            assert!(why.starts_with("no root secret: ") && !why.contains("00ff"), "{why}");
            why
        };
        assert!(refused(None).contains("No such file"));
        assert!(refused(Some("")).ends_with("is empty"));
        assert!(refused(Some("\n")).ends_with("is empty"));
        for text in [&line[1..], &format!("{line}\n{line}\n"), &format!("STORAGE_ROOT_SECRET={line}\n")] {
            assert!(refused(Some(text)).ends_with("is not one line of 64 hex digits"));
        }
        for text in [line.clone(), format!("{line}\n")] {
            std::fs::write(&path, text).unwrap();
            let same =
                Root::from_file(&path).unwrap().secret_for("x") == Root::from_hex(&line).unwrap().secret_for("x");
            assert!(same);
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn key_ids_name_their_scope() {
        let db = Principal::from_key_id(&format!("db-{DB}")).unwrap();
        assert_eq!(db, Principal::Database(Uuid::parse_str(DB).unwrap()));
        assert_eq!(db.key_id(), format!("db-{DB}"));
        let restored = Principal::from_key_id(&format!("db-{DB}.from-{SOURCE}")).unwrap();
        let (id, from) = (Uuid::parse_str(DB).unwrap(), Uuid::parse_str(SOURCE).unwrap());
        assert_eq!(restored, Principal::Restored { id, from });
        assert_eq!(restored.key_id(), format!("db-{DB}.from-{SOURCE}"));
        assert_eq!(Principal::from_key_id(CONTROL_ID), Some(Principal::Control));
        let app = Principal::from_key_id(&format!("app-{DB}"));
        assert_eq!(app, Some(Principal::App(id)));
        assert_eq!(app.map(|app| app.key_id()), Some(format!("app-{DB}")));
        for other in [
            "",
            "db-",
            "db-0190F0E0-7A3B-7C11-9D2E-4B5A6C7D8E9F",
            "db-0190f0e07a3b7c119d2e4b5a6c7d8e9f",
            "db-{0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f}",
            "GK31c2f218a2e44f485b94239e",
            "oxarium-control ",
            "db-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f.from-",
            "db-.from-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f",
            "db-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f.from-oxarium-control",
            "db-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f.from-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f.from-x",
            "app-",
            "app-0190F0E0-7A3B-7C11-9D2E-4B5A6C7D8E9F",
            "app-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e9f.from-0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e90",
        ] {
            assert_eq!(Principal::from_key_id(other), None, "{other}");
        }
    }

    #[test]
    fn a_database_reaches_only_its_own_prefix() {
        let db = Principal::Database(Uuid::parse_str(DB).unwrap());
        for may in [Principal::may_read, Principal::may_write] {
            assert!(may(&db, &format!("databases/{DB}/wal_005/000000010000000000000003.lz4")));
            assert!(may(&db, &format!("databases/{DB}/")));
            assert!(!may(&db, &format!("databases/{DB}")));
            assert!(!may(&db, &format!("databases/{SOURCE}/wal_005/x")));
            assert!(!may(&db, "platform/backup.dump"));
            assert!(!may(&db, "databases/"));
            assert!(!may(&db, ""));
            assert!(may(&Principal::Control, "platform/backup.dump"));
            assert!(may(&Principal::Control, ""));
        }
    }

    #[test]
    fn an_apps_backups_reach_only_their_own_prefix() {
        let app = Principal::App(Uuid::parse_str(DB).unwrap());
        for may in [Principal::may_read, Principal::may_write] {
            assert!(may(&app, &format!("apps/{DB}/lists/x")) && may(&app, &format!("apps/{DB}/")));
            for other in [format!("databases/{DB}/x"), format!("apps/{SOURCE}/x"), format!("apps/{DB}"), String::new()]
            {
                assert!(!may(&app, &other), "{other}");
            }
        }
    }

    #[test]
    fn a_restored_database_reads_its_source_and_writes_only_its_own() {
        let db = Principal::from_key_id(&format!("db-{DB}.from-{SOURCE}")).unwrap();
        let (own, source) = (format!("databases/{DB}/wal_005/x"), format!("databases/{SOURCE}/wal_005/x"));
        assert!(db.may_read(&own) && db.may_write(&own));
        assert!(db.may_read(&source) && !db.may_write(&source));
        for other in ["", "databases/", "platform/x", "databases/0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e91/x"] {
            assert!(!db.may_read(other) && !db.may_write(other), "{other}");
        }
        let root = Root::new([7; 32]);
        assert_ne!(root.secret_for(&db.key_id()), root.secret_for(&format!("db-{DB}")));
    }

    #[test]
    fn secrets_are_derived_and_differ() {
        let root = Root::new(*b"oxarium-storage-golden-root-0000");
        let a = root.secret_for(&format!("db-{DB}"));
        assert_eq!(a.len(), 64);
        assert_ne!(a, root.secret_for(CONTROL_ID));
        assert_ne!(a, Root::new([7; 32]).secret_for(&format!("db-{DB}")));
        assert_eq!(format!("{root:?}"), "Root(..)");
        let read = Root::from_hex(&"07".repeat(32)).unwrap();
        assert_eq!(read.secret_for("x"), Root::new([7; 32]).secret_for("x"));
        for wrong in [String::new(), "07".repeat(31), "07".repeat(33), "0g".repeat(32)] {
            assert!(Root::from_hex(&wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn keys_are_plain_paths() {
        for ok in [
            "a",
            "databases/x/wal_005/000000010000000000000003.lz4",
            "databases/x/wal_005/000000010000000000000003.",
            "basebackups_005/base_000000010000000000000002/tar_partitions/part_1.tar.lz4",
            "logs/2026/12/24/x.ndjson.zst",
            "..a/.b/c..",
        ] {
            assert_eq!(check_key(ok), Ok(()), "{ok}");
        }
        let long_segment = "a".repeat(255);
        let long_key = "a/".repeat(512) + "a";
        let deep = "a/".repeat(16) + "a";
        assert_eq!(check_key(&("a/".repeat(15) + "a")), Ok(()));
        assert!(check_prefix(&("a/".repeat(15) + "a")).is_ok());
        assert!(check_prefix(&"a/".repeat(16)).is_err());
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            "./a",
            "a/../b",
            "a/..",
            "a b",
            "a\\b",
            "a%2Fb",
            "ä",
            "a\0b",
            long_segment.as_str(),
            long_key.as_str(),
            deep.as_str(),
        ] {
            assert_eq!(check_key(bad).map_err(|e| e.code), Err(Code::InvalidObjectName), "{bad:?}");
        }
    }

    #[test]
    fn prefixes_are_starts_of_keys() {
        for ok in ["", "databases/", "databases/x/wal_005/0000000100", "a/.", "a/..", "a."] {
            assert_eq!(check_prefix(ok), Ok(()), "{ok}");
        }
        for bad in ["/", "a//", "../", "a/../", "a b", "//"] {
            assert!(check_prefix(bad).is_err(), "{bad:?}");
        }
        assert_eq!(check_delimiter("/"), Ok(()));
        assert_eq!(check_delimiter(""), Ok(()));
        assert!(check_delimiter("|").is_err());
    }
}
