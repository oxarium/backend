//! Platform migrations (compute.md "Migrations (DB-04)"): plain `.sql`
//! files applied in name order as the `migration` role through a router's
//! `control` listener, each in its own transaction, recorded in
//! `_platform.migrations` (name, SHA-256 as `checksum`, applied at).
//!
//! The same engine serves deployments and the standalone endpoints
//! (`/v1/databases/{id}/migrations`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::config::MigrationLock;
use crate::db::console;
use crate::db::pgwire::PgError;
use crate::db::sqlscan::{self, Finding, Warning};
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::state::AppState;

pub const MAX_FILES: usize = 200;
/// One file, and all files of one request together.
pub const MAX_BYTES: usize = 1024 * 1024;
/// Findings a plan lists, and as many warnings: the first ones over all its
/// files. The true numbers stand beside them.
pub const LISTED_MAX: usize = 100;
/// Plans made at once: to read 1 MiB of SQL takes some 30 MiB for a moment.
static PLANNING: Semaphore = Semaphore::const_new(1);
/// A migration statement may run this long (the role's own timeout is for
/// application queries).
const STATEMENT_TIMEOUT: &str = "15min";
/// Serialises appliers of one database (a session advisory lock).
const APPLY_LOCK: i64 = 0x6f78_6d69_6772;

/// One file of a request or a deployment.
#[derive(Debug, Clone)]
pub struct File {
    pub name: String,
    pub sql: String,
}

impl File {
    pub fn sha256(&self) -> String {
        hex(&crate::crypto::sha256(self.sql.as_bytes()))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.sql$`.
pub fn is_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".sql") else { return false };
    let bytes = stem.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
}

/// Checks the files of a request (`prefix`: where they sit in the body) and
/// returns them in name order.
pub fn validate(files: &[(Option<String>, Option<String>)], prefix: &str, errors: &mut Vec<FieldError>) -> Vec<File> {
    if files.len() > MAX_FILES {
        errors.push(FieldError::new(prefix.to_owned(), "too_many"));
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    let mut total = 0usize;
    let mut out = Vec::with_capacity(files.len());
    for (i, (name, sql)) in files.iter().enumerate() {
        let name_ok = match name.as_deref() {
            None => {
                errors.push(FieldError::new(format!("{prefix}[{i}].name"), "required"));
                false
            }
            Some(name) if !is_name(name) => {
                errors.push(FieldError::new(format!("{prefix}[{i}].name"), "invalid_format"));
                false
            }
            Some(name) if !seen.insert(name.to_owned()) => {
                errors.push(FieldError::new(format!("{prefix}[{i}].name"), "duplicate"));
                false
            }
            Some(_) => true,
        };
        let sql_ok = match sql.as_deref() {
            None => {
                errors.push(FieldError::new(format!("{prefix}[{i}].sql"), "required"));
                false
            }
            Some(sql) if sql.len() > MAX_BYTES => {
                errors.push(FieldError::new(format!("{prefix}[{i}].sql"), "too_long"));
                false
            }
            Some(sql) if sql.contains('\0') => {
                errors.push(FieldError::new(format!("{prefix}[{i}].sql"), "invalid_format"));
                false
            }
            Some(sql) => {
                total += sql.len();
                true
            }
        };
        if let (true, true, Some(name), Some(sql)) = (name_ok, sql_ok, name, sql) {
            out.push(File { name: name.clone(), sql: sql.clone() });
        }
    }
    if total > MAX_BYTES {
        errors.push(FieldError::new(prefix.to_owned(), "too_large"));
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// A row of `_platform.migrations` written by this engine.
#[derive(Debug, Clone)]
pub struct Applied {
    pub name: String,
    pub sha256: String,
    pub applied_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedMigration {
    pub name: String,
    pub sha256: String,
    /// Whether it has a finding, listed or not.
    pub destructive: bool,
    pub transactional: bool,
    /// The first ones ([`LISTED_MAX`] in a plan).
    pub findings: Vec<Finding>,
    /// How many there are in truth.
    #[serde(default)]
    pub findings_count: usize,
    /// Statements that may block a live table (warnings, not approvals), the
    /// first ones. Plans stored before they existed have none.
    #[serde(default)]
    pub warnings: Vec<Warning>,
    #[serde(default)]
    pub warnings_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// `None`: the environment has no database, so nothing will run.
    pub database_id: Option<Uuid>,
    pub pending: Vec<PlannedMigration>,
    pub applied_count: i64,
    pub destructive: bool,
    /// Pending files that run only after the route switch (contract, #27):
    /// the first file with a destructive finding and every later one.
    #[serde(default)]
    pub after_switch: Vec<String>,
    /// `None` until the deployment's release serves; then `pending`, `done`
    /// or `failed`.
    #[serde(default)]
    pub after_switch_state: Option<String>,
    #[serde(default)]
    pub after_switch_error: Option<String>,
}

impl MigrationPlan {
    /// Nothing to apply.
    pub fn empty(database_id: Option<Uuid>) -> Self {
        Self {
            database_id,
            pending: Vec::new(),
            applied_count: 0,
            destructive: false,
            after_switch: Vec::new(),
            after_switch_state: None,
            after_switch_error: None,
        }
    }

    /// Splits the pending files for a deployment that replaces a serving
    /// one: from the first file with a destructive finding on, they run
    /// after the switch, when no old code needs what they remove.
    pub fn defer_contract(&mut self) {
        if let Some(at) = self.pending.iter().position(|p| p.destructive) {
            self.after_switch = self.pending[at..].iter().map(|p| p.name.clone()).collect();
        }
    }
}

/// A recorded file whose content is no longer what was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed(pub String);

impl Changed {
    pub fn detail(&self) -> String {
        format!("migration `{}` was already applied with different content", self.0)
    }

    pub fn into_error(self) -> AppError {
        AppError::unprocessable(ErrorCode::MigrationChanged, self.detail())
    }
}

/// Which of `files` (in name order) are pending against what is recorded.
/// One plan after the other.
pub async fn plan(database_id: Uuid, files: &[File], applied: &[Applied]) -> Result<MigrationPlan, Changed> {
    let _turn = PLANNING.acquire().await;
    plan_now(database_id, files, applied)
}

fn plan_now(database_id: Uuid, files: &[File], applied: &[Applied]) -> Result<MigrationPlan, Changed> {
    let mut pending = Vec::new();
    // Tables made by an earlier pending file are new and empty.
    let mut created = std::collections::HashSet::new();
    // What is still listed.
    let (mut findings, mut warnings) = (LISTED_MAX, LISTED_MAX);
    for file in files {
        let sha256 = file.sha256();
        match applied.iter().find(|a| a.name == file.name) {
            // A row without a checksum was recorded by hand: taken as applied.
            Some(a) if a.sha256.is_empty() || a.sha256 == sha256 => {}
            Some(_) => return Err(Changed(file.name.clone())),
            None => {
                let found = sqlscan::review(&file.sql, &mut created, findings, warnings);
                findings -= found.findings.len();
                warnings -= found.warnings.len();
                pending.push(PlannedMigration {
                    name: file.name.clone(),
                    sha256,
                    destructive: found.findings_count > 0,
                    transactional: sqlscan::transactional(&file.sql),
                    findings: found.findings,
                    findings_count: found.findings_count,
                    warnings: found.warnings,
                    warnings_count: found.warnings_count,
                });
            }
        }
    }
    let destructive = pending.iter().any(|p| p.destructive);
    Ok(MigrationPlan {
        database_id: Some(database_id),
        pending,
        applied_count: i64::try_from(applied.len()).unwrap_or(i64::MAX),
        destructive,
        after_switch: Vec::new(),
        after_switch_state: None,
        after_switch_error: None,
    })
}

/// Why an apply stopped.
#[derive(Debug)]
pub enum Failure {
    Changed(Changed),
    /// A statement failed: its file was rolled back, earlier files stay applied.
    Sql {
        file: String,
        line: u32,
        sqlstate: String,
        message: String,
    },
    /// The database could not be reached or answered unexpectedly.
    Unavailable(AppError),
    /// A statement kept losing its lock wait (#29); its file was rolled back.
    LockTimeout {
        file: String,
        line: u32,
        attempts: u32,
    },
}

impl Failure {
    /// `status_detail` of a deployment / the detail of a problem (no secrets:
    /// only what Postgres said about the statement).
    pub fn detail(&self) -> String {
        match self {
            Failure::Changed(changed) => changed.detail(),
            Failure::Sql { file, line, sqlstate, message } => {
                format!("{file}:{line}: {message} (SQLSTATE {sqlstate})")
            }
            Failure::Unavailable(_) => "the database could not be reached".to_owned(),
            Failure::LockTimeout { file, line, attempts } => {
                format!("{file}:{line}: the table stayed locked by other sessions; gave up after {attempts} attempts")
            }
        }
    }

    /// What the audit log keeps: where it failed and the SQLSTATE. Not what
    /// Postgres said, which can quote values of the user's rows.
    pub fn audit_detail(&self) -> String {
        match self {
            Failure::Sql { file, line, sqlstate, .. } => format!("{file}:{line}: SQLSTATE {sqlstate}"),
            other => other.detail(),
        }
    }

    pub fn into_error(self) -> AppError {
        match self {
            Failure::Changed(changed) => changed.into_error(),
            Failure::Sql { ref sqlstate, .. } => AppError::query_failed(self.detail(), sqlstate.clone(), None),
            Failure::Unavailable(err) => err,
            Failure::LockTimeout { .. } => AppError::conflict(ErrorCode::MigrationLockTimeout, self.detail()),
        }
    }
}

/// What an apply did before it ended.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Names applied by this call, in order.
    pub applied: Vec<String>,
    pub failure: Option<Failure>,
}

type Conn = crate::db::pgwire::PgConn<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

fn unavailable(err: PgError) -> AppError {
    match err {
        // `_platform` comes with the first system migration.
        PgError::Server(e) if matches!(e.code.as_str(), "42P01" | "3F000" | "42501") => {
            AppError::database_not_ready("The database is not ready for migrations yet.")
        }
        other => console::map_error(other),
    }
}

async fn read_applied(conn: &mut Conn) -> Result<Vec<Applied>, PgError> {
    // Names ending in `.sql` are application migrations; system migrations
    // share the table under other names.
    let sql = "SELECT name, coalesce(checksum, ''), \
               to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
               FROM _platform.migrations WHERE name LIKE '%.sql' ORDER BY name";
    let result = conn.run(&[sql], 0, 100_000, 16 << 20).await?;
    Ok(result
        .rows
        .into_iter()
        .filter_map(|row| {
            let mut cells = row.into_iter();
            let (name, sha256, at) = (cells.next()??, cells.next()??, cells.next()??);
            let applied_at = OffsetDateTime::parse(&at, &time::format_description::well_known::Rfc3339).ok()?;
            Some(Applied { name, sha256, applied_at })
        })
        .collect())
}

/// The application migrations recorded in the database, in name order.
pub async fn applied(state: &AppState, db_ref: &str) -> AppResult<Vec<Applied>> {
    let mut conn = console::open(state, db_ref, "migration").await?;
    let rows = read_applied(&mut conn).await.map_err(unavailable);
    conn.close().await;
    rows
}

/// Line of the statement's failing position (1-based character offset).
fn error_line(statement: &sqlscan::Statement, position: Option<u32>) -> u32 {
    let offset = position.map_or(0, |p| p.saturating_sub(1) as usize);
    let newlines = statement.text.chars().take(offset).filter(|c| *c == '\n').count();
    statement.line + u32::try_from(newlines).unwrap_or(0)
}

/// `55P03`: the statement gave up waiting for a lock (`lock_timeout`).
const LOCK_NOT_AVAILABLE: &str = "55P03";

fn lost_lock(err: &PgError) -> bool {
    matches!(err, PgError::Server(e) if e.code == LOCK_NOT_AVAILABLE)
}

/// The pause before retry `n` (0-based): `backoff · 2ⁿ`, ±25 % jitter.
fn backoff(lock: &MigrationLock, n: u32, spin: u16) -> Duration {
    let base = lock.backoff_ms.saturating_mul(1u64 << n.min(16));
    // 75 % .. 125 % of the base.
    let ms = base.saturating_mul(3) / 4 + base.saturating_mul(u64::from(spin)) / (2 * 65_536);
    Duration::from_millis(ms)
}

async fn apply_file(conn: &mut Conn, file: &File, lock: &MigrationLock) -> Result<(), Failure> {
    let transactional = sqlscan::transactional(&file.sql);
    // Name and digest are validated character sets: safe as literals.
    let record =
        format!("INSERT INTO _platform.migrations (name, checksum) VALUES ('{}', '{}')", file.name, file.sha256());
    let lost = |err: PgError| Failure::Unavailable(console::map_error(err));
    let failed = |statement: Option<&sqlscan::Statement>, err: PgError| match err {
        PgError::Server(e) => Failure::Sql {
            file: file.name.clone(),
            line: statement.map_or(1, |s| error_line(s, e.position)),
            sqlstate: e.code.clone(),
            message: e.message.chars().take(500).collect(),
        },
        other => lost(other),
    };
    let timeout = format!("SET statement_timeout = '{STATEMENT_TIMEOUT}'");
    conn.run(&[&timeout], 0, 0, 0).await.map_err(lost)?;
    // A short lock wait (#29): a busy table stalls behind us for at most
    // this long; we try again later instead.
    let short = format!("SET lock_timeout = '{}ms'", lock.timeout_ms);
    // Concurrent forms wait without blocking anyone: no short timeout.
    let patient = "SET lock_timeout = 0";
    let mut waits_short = None;
    let mut attempts = 1u32;
    // A transactional file runs again from the start; otherwise from the
    // statement that lost (the earlier ones are committed).
    let mut from = 0;
    'attempt: loop {
        if transactional {
            conn.run(&["BEGIN"], 0, 0, 0).await.map_err(lost)?;
        }
        for (index, statement) in sqlscan::split(&file.sql).enumerate().skip(from) {
            let short_wait = !statement.is_concurrent();
            if waits_short != Some(short_wait) {
                let set: &str = if short_wait { &short } else { patient };
                conn.run(&[set], 0, 0, 0).await.map_err(lost)?;
                waits_short = Some(short_wait);
            }
            let Err(err) = conn.run(&[&statement.text], 0, 0, 0).await else { continue };
            if transactional {
                let _ = conn.run(&["ROLLBACK"], 0, 0, 0).await;
                // The rollback also undid the `SET` made in the transaction.
                waits_short = None;
            }
            if !lost_lock(&err) {
                return Err(failed(Some(&statement), err));
            }
            if attempts > lock.retries {
                return Err(Failure::LockTimeout { file: file.name.clone(), line: statement.line, attempts });
            }
            tracing::info!(file = %file.name, line = statement.line, attempts, "migration lost a lock wait; retrying");
            let spin = crate::crypto::random_array::<2>().map(u16::from_le_bytes).unwrap_or(32_768);
            tokio::time::sleep(backoff(lock, attempts - 1, spin)).await;
            attempts += 1;
            from = if transactional { 0 } else { index };
            continue 'attempt;
        }
        break;
    }
    let end: &[&str] = if transactional { &[&record, "COMMIT"] } else { &[&record] };
    for sql in end {
        if let Err(err) = conn.run(&[sql], 0, 0, 0).await {
            let failure = failed(None, err);
            if transactional {
                let _ = conn.run(&["ROLLBACK"], 0, 0, 0).await;
            }
            return Err(failure);
        }
    }
    Ok(())
}

/// Applies the pending ones of `files` (name order). One applier at a time
/// per database; what is recorded is read again under that lock, so a
/// concurrent apply of the same files is harmless.
pub async fn apply(state: &AppState, db_ref: &str, database_id: Uuid, files: &[File]) -> Outcome {
    let mut out = Outcome::default();
    let mut conn = match console::open(state, db_ref, "migration").await {
        Ok(conn) => conn,
        Err(err) => {
            out.failure = Some(Failure::Unavailable(err));
            return out;
        }
    };
    let lock = format!("SELECT pg_advisory_lock({APPLY_LOCK})");
    let recorded = match conn.run(&[&lock], 0, 0, 0).await {
        Ok(_) => read_applied(&mut conn).await,
        Err(err) => Err(err),
    };
    let pending = match recorded {
        Err(err) => {
            out.failure = Some(Failure::Unavailable(unavailable(err)));
            return out;
        }
        Ok(recorded) => match plan(database_id, files, &recorded).await {
            Ok(plan) => plan.pending,
            Err(changed) => {
                out.failure = Some(Failure::Changed(changed));
                conn.close().await;
                return out;
            }
        },
    };
    for planned in &pending {
        let Some(file) = files.iter().find(|f| f.name == planned.name) else { continue };
        match apply_file(&mut conn, file, &state.config.databases.migration_lock).await {
            Ok(()) => out.applied.push(file.name.clone()),
            Err(failure) => {
                out.failure = Some(failure);
                break;
            }
        }
    }
    // Closing the session releases the lock.
    conn.close().await;
    out
}

/// Runs the seed of a preview database (`[database] seed`) unless
/// `record` is already in `_platform.migrations`: once per database, in one
/// transaction. Failures name it `shown`.
pub async fn apply_seed(state: &AppState, db_ref: &str, record: &str, shown: &str, sql: &str) -> Outcome {
    let mut out = Outcome::default();
    let mut conn = match console::open(state, db_ref, "migration").await {
        Ok(conn) => conn,
        Err(err) => {
            out.failure = Some(Failure::Unavailable(err));
            return out;
        }
    };
    // `record` is a constant of the caller, not user input.
    let lock = format!("SELECT pg_advisory_lock({APPLY_LOCK})");
    let seen = format!("SELECT 1 FROM _platform.migrations WHERE name = '{record}'");
    let done = match conn.run(&[&lock], 0, 0, 0).await {
        Ok(_) => conn.run(&[&seen], 0, 1, 1024).await.map(|r| !r.rows.is_empty()),
        Err(err) => Err(err),
    };
    match done {
        Err(err) => out.failure = Some(Failure::Unavailable(unavailable(err))),
        Ok(true) => {}
        Ok(false) => {
            let file = File { name: record.to_owned(), sql: sql.to_owned() };
            match apply_file(&mut conn, &file, &state.config.databases.migration_lock).await {
                Ok(()) => out.applied.push(shown.to_owned()),
                Err(Failure::Sql { line, sqlstate, message, .. }) => {
                    out.failure = Some(Failure::Sql { file: shown.to_owned(), line, sqlstate, message });
                }
                Err(other) => out.failure = Some(other),
            }
        }
    }
    conn.close().await;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, sql: &str) -> File {
        File { name: name.to_owned(), sql: sql.to_owned() }
    }

    #[test]
    fn lock_retries_back_off_doubling_with_jitter() {
        let lock = MigrationLock { timeout_ms: 2000, retries: 5, backoff_ms: 1000 };
        let ms = |n, spin| backoff(&lock, n, spin).as_millis();
        // 1, 2, 4, 8, 16 s at the middle; 75 %..125 % at the ends.
        assert_eq!([0, 1, 2, 3, 4].map(|n| ms(n, 32_768)), [1000, 2000, 4000, 8000, 16_000]);
        assert_eq!((ms(0, 0), ms(0, u16::MAX)), (750, 1249));
        assert!(backoff(&MigrationLock { backoff_ms: u64::MAX, ..lock }, 40, u16::MAX).as_millis() > 0, "no overflow");
    }

    #[test]
    fn names_are_plain_sql_file_names() {
        assert!(is_name("0001_init.sql") && is_name("a.b-c.sql"));
        for bad in ["init", ".sql", "../x.sql", "a/b.sql", "-x.sql", "a b.sql", "a'b.sql"] {
            assert!(!is_name(bad), "{bad}");
        }
        assert!(is_name(&format!("{}.sql", "a".repeat(128))) && !is_name(&format!("{}.sql", "a".repeat(129))));
    }

    #[test]
    fn plan_lists_pending_files_and_refuses_changed_ones() {
        let id = Uuid::now_v7();
        let files = [
            file("0001_init.sql", "CREATE TABLE a (id int);"),
            file("0002_drop.sql", "ALTER TABLE a DROP COLUMN id;\nDROP TABLE b;"),
            file("0003_index.sql", "-- oxarium: no-transaction\nCREATE INDEX CONCURRENTLY i ON a (id);"),
        ];
        let now = OffsetDateTime::now_utc();
        let recorded = |f: &File| Applied { name: f.name.clone(), sha256: f.sha256(), applied_at: now };

        let ok = |r: Result<MigrationPlan, Changed>| r.unwrap_or_else(|e| panic!("{e:?}"));
        let all = ok(plan_now(id, &files, &[]));
        assert_eq!(all.database_id, Some(id));
        assert_eq!(all.applied_count, 0);
        assert!(all.destructive);
        let pending: Vec<(&str, bool, bool, usize)> =
            all.pending.iter().map(|p| (p.name.as_str(), p.destructive, p.transactional, p.findings.len())).collect();
        assert_eq!(
            pending,
            [("0001_init.sql", false, true, 0), ("0002_drop.sql", true, true, 2), ("0003_index.sql", false, false, 0)]
        );
        assert_eq!(all.pending[1].findings[1].line, 2);
        assert_eq!(all.pending[0].sha256.len(), 64);

        // Applied files are skipped; the rest is not destructive.
        let some = ok(plan_now(id, &files, &[recorded(&files[0]), recorded(&files[1])]));
        assert_eq!(some.pending.len(), 1);
        assert_eq!(some.applied_count, 2);
        assert!(!some.destructive);

        // A recorded file must be unchanged; a row without a checksum counts as applied.
        let mut changed = recorded(&files[0]);
        changed.sha256 = "0".repeat(64);
        assert_eq!(plan_now(id, &files, &[changed.clone()]), Err(Changed("0001_init.sql".to_owned())));
        changed.sha256 = String::new();
        assert_eq!(ok(plan_now(id, &files, &[changed])).pending.len(), 2);
    }

    #[test]
    fn lock_hazards_are_warnings_and_new_tables_are_exempt() {
        let id = Uuid::now_v7();
        let files = [
            file("0001_t.sql", "CREATE TABLE t (id int);\nCREATE INDEX t_id ON t (id);"),
            file("0002_idx.sql", "CREATE INDEX t_id2 ON t (id);\nCREATE INDEX o_id ON orders (id);"),
        ];
        let all = plan_now(id, &files, &[]).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(all.pending[0].warnings.is_empty(), "the table is new");
        let warned: Vec<(u32, &str)> = all.pending[1].warnings.iter().map(|w| (w.line, w.statement.as_str())).collect();
        assert_eq!(warned, [(2, "CREATE INDEX o_id ON orders (id)")], "t is new in this plan; orders is not");
        assert!(!all.destructive, "warnings never make a plan destructive");
        // A plan stored before warnings existed still reads.
        let old: PlannedMigration = serde_json::from_value(serde_json::json!({
            "name": "a.sql", "sha256": "x", "destructive": false, "transactional": true, "findings": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(old.warnings.is_empty());
    }

    #[test]
    fn a_plan_lists_the_first_findings_and_warnings_and_counts_them_all() {
        let id = Uuid::now_v7();
        let files = [
            file("0001_a.sql", &"DROP TABLE a;\nLOCK b;\n".repeat(60)),
            file("0002_b.sql", &"DROP TABLE c;\nLOCK d;\n".repeat(60)),
            file("0003_c.sql", "DROP TABLE e;"),
            file("0004_d.sql", "LOCK f;"),
        ];
        let mut all = plan_now(id, &files, &[]).unwrap_or_else(|e| panic!("{e:?}"));
        let listed: Vec<[usize; 4]> = all
            .pending
            .iter()
            .map(|p| [p.findings.len(), p.findings_count, p.warnings.len(), p.warnings_count])
            .collect();
        assert_eq!(listed, [[60, 60, 60, 60], [40, 60, 40, 60], [0, 1, 0, 0], [0, 0, 0, 1]]);
        assert_eq!(all.pending[1].findings[39].line, 79, "the first ones");
        // What is not listed counts all the same: for the approval and for what waits until the switch.
        assert_eq!(all.pending.iter().map(|p| p.destructive).collect::<Vec<_>>(), [true, true, true, false]);
        assert!(all.destructive);
        all.defer_contract();
        assert_eq!(all.after_switch.len(), 4);

        // A file as long as they may be, of the shortest statements that are warned about.
        let long = plan_now(id, &[file("a.sql", &"LOCK a;".repeat(MAX_BYTES / 7))], &[]);
        let long = long.unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!((long.pending[0].warnings.len(), long.pending[0].warnings_count), (LISTED_MAX, MAX_BYTES / 7));
        assert!(serde_json::to_vec(&long).is_ok_and(|json| json.len() < 64 << 10));
    }

    #[test]
    fn contract_files_are_split_off_after_the_first_destructive_one() {
        let id = Uuid::now_v7();
        let files = [
            file("0001_add.sql", "ALTER TABLE a ADD COLUMN b int;"),
            file("0002_drop.sql", "ALTER TABLE a DROP COLUMN c;"),
            file("0003_add.sql", "CREATE TABLE d (id int);"),
        ];
        let mut split = plan_now(id, &files, &[]).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(split.after_switch.is_empty(), "nothing is deferred unless asked");
        split.defer_contract();
        assert_eq!(split.after_switch, ["0002_drop.sql", "0003_add.sql"]);
        let mut plain = plan_now(id, &[files[0].clone(), files[2].clone()], &[]).unwrap_or_else(|e| panic!("{e:?}"));
        plain.defer_contract();
        assert!(plain.after_switch.is_empty());
        let json = serde_json::to_value(&split).unwrap_or_default();
        assert_eq!(json["after_switch_state"], serde_json::Value::Null);
        let old: MigrationPlan = serde_json::from_value(serde_json::json!({
            "database_id": null, "pending": [], "applied_count": 0, "destructive": false
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(old.after_switch.is_empty() && old.after_switch_state.is_none());
    }

    #[test]
    fn request_files_are_validated_and_sorted() {
        let mut errors = Vec::new();
        let input = vec![
            (Some("b.sql".to_owned()), Some("SELECT 2".to_owned())),
            (Some("a.sql".to_owned()), Some("SELECT 1".to_owned())),
        ];
        let files = validate(&input, "files", &mut errors);
        assert!(errors.is_empty());
        assert_eq!(files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a.sql", "b.sql"]);

        let bad = vec![
            (Some("a.sql".to_owned()), Some("x".repeat(MAX_BYTES - 1))),
            (Some("a.sql".to_owned()), Some("SELECT 1".to_owned())),
            (Some("nope".to_owned()), None),
            (None, Some("SELECT \0".to_owned())),
        ];
        validate(&bad, "files", &mut errors);
        let got: Vec<(String, &str)> = errors.iter().map(|e| (e.field.clone(), e.code)).collect();
        assert_eq!(
            got,
            [
                ("files[1].name".to_owned(), "duplicate"),
                ("files[2].name".to_owned(), "invalid_format"),
                ("files[2].sql".to_owned(), "required"),
                ("files[3].name".to_owned(), "required"),
                ("files[3].sql".to_owned(), "invalid_format"),
                ("files".to_owned(), "too_large"),
            ]
        );
        let mut errors = Vec::new();
        let many: Vec<_> = (0..201).map(|i| (Some(format!("{i}.sql")), Some(String::new()))).collect();
        assert!(validate(&many, "files", &mut errors).is_empty());
        assert_eq!(errors[0].code, "too_many");
    }

    #[test]
    fn failures_name_the_file_and_line() {
        let s = &sqlscan::statements("SELECT 1;\nCREATE TABLE a (\n  id int,\n  oops\n);")[1];
        assert_eq!(s.line, 2);
        // Position 31 is on the statement's third line.
        assert_eq!(error_line(s, Some(31)), 4);
        assert_eq!(error_line(s, None), 2);
        let f = Failure::Sql { file: "a.sql".into(), line: 4, sqlstate: "42601".into(), message: "syntax".into() };
        assert_eq!(f.detail(), "a.sql:4: syntax (SQLSTATE 42601)");
    }
}
