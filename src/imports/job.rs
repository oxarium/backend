//! One import job (migration.md): the preview import (Supabase dump and
//! restore, users counted, verification) or the cutover (production
//! database, users into the Workspace DB, staged variables, domains).
//! Each finished phase is stored in the report, so a job taken over after a
//! lost lease skips what is already done.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use super::biome;
use super::catalog::{self, Catalog};
use super::report::{Check, CutoverReport, DatabaseReport, DomainReport, Report, Verification};
use super::restore::{self, Restorer};
use super::source::{self, Sealed, Source, SourceConn};
use super::users::{self, Reader};
use super::{JobError, MAX_ATTEMPTS};
use crate::crypto::{Aad, new_opaque_token};
use crate::domain::Extension;
use crate::effects::Effects;
use crate::repo::{self, audit::Resource, databases::DatabaseRow, imports::ImportRow};
use crate::service::AuditCtx;
use crate::state::AppState;

/// A job runs at most this long.
const JOB_TIMEOUT: Duration = Duration::from_secs(6 * 3600);
/// How long a target database may take to become ready.
const READY_WAIT: Duration = Duration::from_secs(15 * 60);
/// How long the restore waits for requested extensions.
const EXTENSION_WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(500);
/// How long a ready database may still refuse to open: the routers learn its route a moment after
/// the node reports it (in a fleet, through their long-poll), and a full one answers `overloaded`.
const OPEN_WAIT: Duration = Duration::from_secs(60);
/// Domains an environment takes (`service::domains`' limit).
pub const DOMAINS_MAX: usize = 20;

/// Bytes of a stored report. Its lists are capped, so real names stay far below this.
const REPORT_MAX: usize = 8 * 1024 * 1024;

/// Takes so many bytes at the most, and keeps none.
struct Room(usize);

impl std::io::Write for Room {
    fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.checked_sub(piece.len()).ok_or(std::io::ErrorKind::FileTooLarge)?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The worker's lease on a job, renewed in the background.
struct Lease {
    lost: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Lease {
    fn start(state: &AppState, id: Uuid, attempts: i32) -> Self {
        let lost = Arc::new(AtomicBool::new(false));
        let flag = lost.clone();
        let db = state.db.clone();
        let task = tokio::spawn(async move {
            let every = Duration::from_secs(u64::from(repo::imports::LEASE_S.unsigned_abs()) / 3);
            loop {
                tokio::time::sleep(every).await;
                match repo::imports::renew(&db, id, attempts).await {
                    Ok(true) => {}
                    Ok(false) => {
                        flag.store(true, Ordering::Release);
                        return;
                    }
                    Err(err) => tracing::warn!(error = %err, import = %id, "import lease renewal failed"),
                }
            }
        });
        Self { lost, task }
    }

    fn lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    fn check(&self) -> Result<(), JobError> {
        if self.lost() { Err(JobError::new("interrupted", "The job was canceled or taken over.")) } else { Ok(()) }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Runs a claimed job to its end and records the outcome.
pub async fn run(state: &AppState, row: ImportRow) {
    let lease = Lease::start(state, row.id, row.attempts);
    let work = async {
        if row.attempts > MAX_ATTEMPTS {
            return Err(JobError::new("interrupted", "Three workers stopped before the job finished."));
        }
        match row.state.as_str() {
            "importing" => import(state, &row, &lease).await,
            "cutting_over" => cutover(state, &row, &lease).await,
            other => Err(JobError::internal(format!("import claimed in state {other}"))),
        }
    };
    let result = tokio::time::timeout(JOB_TIMEOUT, work)
        .await
        .unwrap_or_else(|_| Err(JobError::new("interrupted", "The job ran longer than 6 h.")));
    if lease.lost() {
        tracing::info!(import = %row.id, "import job stopped: canceled or taken over");
        return;
    }
    let Err(err) = result else { return };
    tracing::info!(import = %row.id, code = err.code, "import job failed");
    let recorded = if row.state == "cutting_over" {
        crate::service::imports::cutover_failed(state, &row, &err).await
    } else {
        crate::service::imports::job_failed(state, &row, &err).await
    };
    if let Err(e) = recorded {
        tracing::error!(error = %e, import = %row.id, "recording an import failure failed");
    }
}

fn parse_report(row: &ImportRow) -> Report {
    serde_json::from_str(row.report.get()).unwrap_or_default()
}

async fn save(state: &AppState, row: &ImportRow, lease: &Lease, report: &Report) -> Result<(), JobError> {
    lease.check()?;
    // Not in a cutover: that adds little, and is not to end half-way.
    if report.cutover.is_none() && serde_json::to_writer(Room(REPORT_MAX), report).is_err() {
        return Err(JobError::new("source_invalid", "The source's catalog is larger than an import handles."));
    }
    if !repo::imports::save_report(&state.db, row.id, row.attempts, report).await? {
        return Err(JobError::new("interrupted", "The job was canceled or taken over."));
    }
    Ok(())
}

/// The sealed source as it was given (Biome's options are in it).
fn open_sealed(state: &AppState, row: &ImportRow) -> Result<(Source, Sealed), JobError> {
    let (Some(key_id), Some(blob)) = (row.source_key_id.as_deref(), row.source_sealed.as_deref()) else {
        return Err(JobError::internal("import without its sealed source"));
    };
    let plain = state.keyring.open(key_id, blob, Aad::ImportSource { import_id: row.id })?;
    let sealed: Sealed = serde_json::from_slice(&plain).map_err(JobError::internal)?;
    drop(plain);
    let source = Source::parse(&sealed.database_url, sealed.ca_certificate.as_deref())
        .map_err(|_| JobError::internal("the sealed source no longer parses"))?;
    Ok((source, sealed))
}

/// The sealed Supabase connection.
fn open_source(state: &AppState, row: &ImportRow) -> Result<Source, JobError> {
    let (Some(key_id), Some(blob)) = (row.source_key_id.as_deref(), row.source_sealed.as_deref()) else {
        return Err(JobError::internal("import without its sealed source"));
    };
    let plain = state.keyring.open(key_id, blob, Aad::ImportSource { import_id: row.id })?;
    let sealed: Sealed = serde_json::from_slice(&plain).map_err(JobError::internal)?;
    drop(plain);
    Source::parse(&sealed.database_url, sealed.ca_certificate.as_deref())
        .map_err(|_| JobError::internal("the sealed source no longer parses"))
}

fn audit_ctx(row: &ImportRow) -> AuditCtx {
    let _ = row;
    AuditCtx::system()
}

// ------------------------------------------------------------------ import

async fn import(state: &AppState, row: &ImportRow, lease: &Lease) -> Result<(), JobError> {
    let mut report = parse_report(row);
    if row.has("supabase") {
        let restored = report.database.as_ref().is_some_and(|d| d.restored);
        if !restored || report.auth.is_none() {
            let env_id = row
                .preview_environment_id
                .ok_or_else(|| JobError::new("database_not_ready", "The preview environment was deleted."))?;
            let source = open_source(state, row)?;
            let mut src = source::connect(state, &source).await?;
            let cat = catalog::read(&mut src).await?;
            if !restored {
                let db = repo::databases::for_environment(&state.db, env_id)
                    .await?
                    .ok_or_else(|| JobError::new("database_not_ready", "The preview environment has no database."))?;
                let previous = report.database.take().filter(|d| d.committing);
                let committed = previous.is_some() && committed_before(state, lease, db.id, &cat).await?;
                if let (true, Some(mut done)) = (committed, previous) {
                    // The worker before stopped after its commit, before
                    // recording it: the tables are its restore.
                    done.committing = false;
                    done.restored = true;
                    report.database = Some(done);
                } else {
                    // What will be restored is visible while the job waits.
                    report.database = Some(restore::describe(&cat, &[]));
                    save(state, row, lease, &report).await?;
                    let staged = restore_into(state, row, lease, &mut src, &cat, db.id, false).await?;
                    report.database = Some(staged.committing());
                    save(state, row, lease, &report).await?;
                    report.database = Some(staged.commit(lease).await?);
                }
                save(state, row, lease, &report).await?;
            }
            if report.auth.is_none() {
                report.auth = Some(Reader::new(&mut src).await?.count(&mut src).await?);
                save(state, row, lease, &report).await?;
            }
            catalog::finish(&mut src).await;
            src.close().await;
        }
    }
    if row.has("biome") && !report.biome.as_ref().is_some_and(|b| b.history_written) {
        import_biome(state, row, lease, &mut report).await?;
    }
    repo::imports::set_state(&state.db, row.id, "verifying").await?;
    report.verification = Some(verify(&report));
    lease.check()?;
    crate::service::imports::job_ready(state, row, &report).await.map_err(JobError::from)
}

/// Asks for `wanted` on the database (as `PUT …/extensions/{name}` does).
async fn request_extensions(
    state: &AppState,
    row: &ImportRow,
    database_id: Uuid,
    wanted: &[Extension],
) -> Result<(), JobError> {
    let mut tx = state.db.begin().await?;
    let db = repo::databases::lock_one(&mut tx, database_id)
        .await?
        .ok_or_else(|| JobError::new("database_not_ready", "The target database was deleted."))?;
    let added: Vec<Extension> =
        wanted.iter().copied().filter(|e| !db.extensions.iter().any(|x| x == e.as_str())).collect();
    if added.is_empty() {
        return Ok(());
    }
    let mut list = db.extensions.clone();
    list.extend(added.iter().map(|e| e.as_str().to_owned()));
    repo::databases::set_extensions(&mut *tx, database_id, &list).await?;
    let bumped = crate::db::controller::respec(&mut tx, state, database_id).await?;
    let audit = audit_ctx(row);
    for ext in &added {
        let mut event = audit
            .event(Some(row.workspace_id), "database.extension_added")
            .resource(Resource::new("database", database_id, &db.db_ref))
            .meta(json!({ "extension": ext, "import_id": row.id }));
        if let Some(project) = db.project_id {
            event = event.project(project);
        }
        repo::audit::insert(&mut *tx, &event).await?;
    }
    tx.commit().await?;
    Effects { bumped, ..Effects::default() }.apply(state).await;
    Ok(())
}

async fn wait_ready(state: &AppState, lease: &Lease, database_id: Uuid) -> Result<DatabaseRow, JobError> {
    let deadline = Instant::now() + READY_WAIT;
    loop {
        lease.check()?;
        let db = repo::databases::get(&state.db, database_id)
            .await?
            .filter(|d| d.status != "deleting")
            .ok_or_else(|| JobError::new("database_not_ready", "The target database was deleted."))?;
        if db.status == "ready" && db.instance_id.is_some() && db.op.is_none() {
            return Ok(db);
        }
        if Instant::now() >= deadline {
            return Err(JobError::new("database_not_ready", "The target database did not become ready within 15 min."));
        }
        tokio::time::sleep(POLL).await;
    }
}

type Target = crate::db::pgwire::PgConn<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

/// Waits until the database is ready, then opens it as `migration`, trying again for up to
/// [`OPEN_WAIT`]: nothing has been written before it opens, so trying again is safe. The last
/// cause goes to the log, not into the answer. `what` names it in the answer.
async fn open_ready(state: &AppState, lease: &Lease, database_id: Uuid, what: &str) -> Result<Target, JobError> {
    let db = wait_ready(state, lease, database_id).await?;
    let deadline = Instant::now() + OPEN_WAIT;
    loop {
        match crate::db::console::open(state, &db.db_ref, "migration").await {
            Ok(dst) => return Ok(dst),
            Err(err) if Instant::now() >= deadline => {
                tracing::warn!(error = %err, %database_id, "import: the database is ready but does not open");
                return Err(JobError::new("database_not_ready", &format!("The {what} could not be reached.")));
            }
            Err(_) => {}
        }
        tokio::time::sleep(POLL).await;
        lease.check()?;
    }
}

/// A restore that ran in its transaction and waits for the commit. The
/// caller stores [`Staged::committing`] first: the commit and the stored
/// report are in two databases, so a job taken over in between must be able
/// to tell its own committed restore from tables of someone else.
struct Staged {
    dst: Target,
    report: DatabaseReport,
}

impl Staged {
    /// The report as stored just before the commit.
    fn committing(&self) -> DatabaseReport {
        DatabaseReport { committing: true, ..self.report.clone() }
    }

    async fn commit(mut self, lease: &Lease) -> Result<DatabaseReport, JobError> {
        lease.check()?;
        restore::commit(&mut self.dst).await?;
        self.dst.close().await;
        Ok(DatabaseReport { restored: true, committing: false, ..self.report })
    }
}

/// Whether the target has tables in the schemas `cat` restores: after a
/// stored `committing`, the commit went through (the database had none
/// before: a fresh preview, or a production checked by `target_not_empty`).
async fn committed_before(state: &AppState, lease: &Lease, database_id: Uuid, cat: &Catalog) -> Result<bool, JobError> {
    let mut dst = open_ready(state, lease, database_id, "target database").await?;
    let found = restore::existing_tables(&mut dst, &restore::restored_schemas(cat)).await?;
    dst.close().await;
    Ok(found > 0)
}

/// Requests the allowed extensions, waits for the database and for them,
/// and restores `cat` into it in one transaction, left open for the caller
/// to commit. `cutover`: refuse a database that already has tables in an
/// imported schema.
async fn restore_into(
    state: &AppState,
    row: &ImportRow,
    lease: &Lease,
    src: &mut SourceConn,
    cat: &Catalog,
    database_id: Uuid,
    cutover: bool,
) -> Result<Staged, JobError> {
    let wanted: Vec<Extension> = cat.extensions.iter().filter_map(|e| Extension::parse(&e.name)).collect();
    request_extensions(state, row, database_id, &wanted).await?;
    let mut dst = open_ready(state, lease, database_id, "target database").await?;
    if cutover && restore::existing_tables(&mut dst, &restore::restored_schemas(cat)).await? > 0 {
        return Err(JobError::new(
            "target_not_empty",
            "The production database already has tables in a schema the import restores.",
        ));
    }
    let deadline = Instant::now() + EXTENSION_WAIT;
    let installed = loop {
        let installed = restore::installed_extensions(&mut dst).await?;
        if wanted.iter().all(|e| installed.iter().any(|i| i == e.as_str())) || Instant::now() >= deadline {
            break installed;
        }
        lease.check()?;
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    restore::begin(&mut dst).await?;
    let mut restorer = Restorer::new(src, &mut dst, restore::describe(cat, &installed));
    restorer.run(cat).await?;
    let report = restorer.report;
    Ok(Staged { dst, report })
}

fn check(name: &str, status: &str, detail: String) -> Check {
    Check { name: name.to_owned(), status: status.to_owned(), detail }
}

/// migration.md "Verification".
pub fn verify(report: &Report) -> Verification {
    let mut checks = Vec::new();
    if let Some(db) = &report.database {
        let rows: u64 = db.tables.iter().filter_map(|t| t.rows_written).sum();
        let bad = db.tables.iter().filter(|t| t.status != "imported" || t.rows_read != t.rows_written).count();
        let detail = format!("{} tables, {rows} rows", db.tables.len());
        checks.push(if bad == 0 {
            check("rows", "passed", detail)
        } else {
            check("rows", "failed", format!("{detail}; {bad} tables differ or failed"))
        });
        checks.push(if db.failed.is_empty() {
            check("objects", "passed", format!("{} objects restored", db.objects.values().sum::<u64>()))
        } else {
            check("objects", "warning", format!("{} statements failed", db.failed.len()))
        });
        let missing: Vec<&str> = db
            .extensions
            .iter()
            .filter(|e| matches!(e.status.as_str(), "not_allowed" | "pending"))
            .map(|e| e.name.as_str())
            .collect();
        checks.push(if missing.is_empty() {
            check("extensions", "passed", "every extension is available".to_owned())
        } else {
            check("extensions", "warning", format!("not available: {}", missing.join(", ")))
        });
        checks.push(if db.rls.policies.is_empty() && db.rls.tables.is_empty() {
            check("rls", "passed", "no row level security at the source".to_owned())
        } else {
            check(
                "rls",
                "warning",
                format!("{} policies on {} tables not carried over", db.rls.policies.len(), db.rls.tables.len()),
            )
        });
    }
    if let Some(auth) = &report.auth {
        let skipped: u64 = auth.skipped.values().sum();
        let mut detail = format!("{} users, {} with a password", auth.importable, auth.with_password);
        if auth.with_second_step > 0 {
            detail.push_str(&format!(
                "; {} with a second step at the source, which does not come along: they come without their password \
                 and sign in with a mailed code or set a new one by mail",
                auth.with_second_step
            ));
        }
        let complete = auth.unsupported_providers.is_empty() && auth.unsupported_hash == 0;
        checks.push(if skipped == 0 && complete && auth.with_second_step == 0 {
            check("users", "passed", detail)
        } else {
            check("users", "warning", format!("{detail}; {skipped} skipped, see the report"))
        });
    }
    if let Some(b) = &report.biome {
        let skipped: u64 = b.users.skipped.values().sum();
        let detail = format!("{} accounts, {} suspended", b.users.importable, b.users.suspended);
        checks.push(if skipped == 0 {
            check("users", "passed", detail)
        } else {
            check("users", "warning", format!("{detail}; {skipped} skipped, see the report"))
        });
        let detail =
            format!("{} balances, Rp{} in total, {} below zero", b.wallet.accounts, b.wallet.total, b.wallet.negative);
        checks.push(if !b.ledger_enabled {
            check("balances", "failed", "balances are off on this instance (LEDGER=off)".to_owned())
        } else if b.wallet.left_out_entries > 0 {
            check(
                "balances",
                "warning",
                format!("{detail}; Rp{} of accounts not imported stays behind", b.wallet.left_out_total),
            )
        } else {
            check("balances", "passed", detail)
        });
        checks.push(check(
            "history",
            if b.history_written { "passed" } else { "warning" },
            format!("{} payments, {} plan grants, {} running plans", b.payments, b.plan_grants, b.plans),
        ));
        let by_hand = b.not_carried.iter().filter(|n| n.value.is_some()).count();
        checks.push(check(
            "app",
            if by_hand == 0 { "passed" } else { "warning" },
            format!("{} redirect URIs; {by_hand} settings to set up by hand", b.app.redirect_uris.len()),
        ));
    }
    if let Some(v) = &report.vercel {
        let imported = v.variables.iter().filter(|x| x.status.iter().any(|s| s == "preview" || s == "staged")).count();
        let not = v.variables.len() - imported;
        let detail = format!("{imported} imported, {not} not imported");
        checks.push(check("variables", if not == 0 { "passed" } else { "warning" }, detail));
        let staged = v.domains.iter().filter(|d| d.status == "staged").count();
        let other = v.domains.len() - staged;
        checks.push(check(
            "domains",
            if other == 0 { "passed" } else { "warning" },
            format!("{staged} domains move at cutover, {other} do not"),
        ));
    }
    Verification { passed: checks.iter().all(|c| c.status != "failed"), checks }
}

// ------------------------------------------------------------------ cutover

async fn cutover(state: &AppState, row: &ImportRow, lease: &Lease) -> Result<(), JobError> {
    let mut report = parse_report(row);
    let mut cut = report.cutover.clone().unwrap_or_default();
    let prod_id = repo::imports::production_environment(&state.db, row.project_id)
        .await?
        .ok_or_else(|| JobError::internal("project without a production environment"))?;
    let prod = repo::environments::get_ref(&state.db, prod_id)
        .await?
        .ok_or_else(|| JobError::internal("production environment vanished"))?;
    crate::service::imports::cutover_started(state, row).await?;
    let committing = |step: &Option<Value>| step.as_ref().is_some_and(|s| s.get("committing").is_some());
    if row.has("supabase") && (cut.database.is_none() || committing(&cut.database) || cut.users.is_none()) {
        let source = open_source(state, row)?;
        let mut src = source::connect(state, &source).await?;
        let cat = catalog::read(&mut src).await?;
        if cut.database.is_none() || committing(&cut.database) {
            let database_id = ensure_database(state, row, &prod).await?;
            let previous = cut.database.take().filter(|d| d.get("committing").is_some());
            let committed = previous.is_some() && committed_before(state, lease, database_id, &cat).await?;
            if let (true, Some(mut done)) = (committed, previous) {
                // Committed by the worker before, which stopped before
                // recording it.
                if let Some(map) = done.as_object_mut() {
                    map.remove("committing");
                }
                cut.database = Some(done);
            } else {
                let staged = restore_into(state, row, lease, &mut src, &cat, database_id, true).await?;
                let done = &staged.report;
                let mut summary = json!({
                    "database_id": database_id,
                    "tables": done.tables.iter().filter(|t| t.status == "imported").count(),
                    "rows": done.tables.iter().filter_map(|t| t.rows_written).sum::<u64>(),
                    "failed": done.failed.len() + done.tables.iter().filter(|t| t.status != "imported").count(),
                });
                summary["committing"] = json!(true);
                cut.database = Some(summary.clone());
                report.cutover = Some(cut.clone());
                save(state, row, lease, &report).await?;
                staged.commit(lease).await?;
                if let Some(map) = summary.as_object_mut() {
                    map.remove("committing");
                }
                cut.database = Some(summary);
            }
            report.cutover = Some(cut.clone());
            save(state, row, lease, &report).await?;
        }
        if cut.users.is_none() {
            cut.users = Some(import_users(state, row, lease, &mut src).await?);
            report.cutover = Some(cut.clone());
            save(state, row, lease, &report).await?;
        }
        catalog::finish(&mut src).await;
        src.close().await;
    }
    if row.has("biome") && cut.history.is_none() {
        cutover_biome(state, row, lease, &prod, &mut report, &mut cut).await?;
    }
    if row.has("vercel") && cut.variables.is_none() {
        cut.variables = Some(write_variables(state, row, &prod).await?);
        report.cutover = Some(cut.clone());
        save(state, row, lease, &report).await?;
    }
    if row.has("vercel") && cut.domains.is_none() {
        let domains = add_domains(state, row, &prod, &mut report).await?;
        cut.domains = Some(domains);
        report.cutover = Some(cut.clone());
        save(state, row, lease, &report).await?;
    }
    report.cutover = Some(cut);
    lease.check()?;
    crate::service::imports::cutover_done(state, row, &report).await.map_err(JobError::from)
}

/// The production database, created when the environment has none.
async fn ensure_database(
    state: &AppState,
    row: &ImportRow,
    prod: &repo::environments::EnvironmentRef,
) -> Result<Uuid, JobError> {
    if let Some(db) = repo::databases::for_environment(&state.db, prod.id).await? {
        return Ok(db.id);
    }
    let audit = audit_ctx(row);
    let mut tx = state.db.begin().await?;
    let effects = crate::service::databases::create_for_preview(&mut tx, state, &audit, prod).await?;
    let db = repo::databases::for_environment(&mut *tx, prod.id)
        .await?
        .ok_or_else(|| JobError::internal("the production database was not created"))?;
    effects.commit(state, tx).await?;
    Ok(db.id)
}

async fn import_users(
    state: &AppState,
    row: &ImportRow,
    lease: &Lease,
    src: &mut SourceConn,
) -> Result<Value, JobError> {
    let mut reader = Reader::new(src).await?;
    let mut ws = None;
    let (mut inserted, mut passwords) = (0u64, 0u64);
    while let Some(batch) = reader.next(src).await? {
        lease.check()?;
        if batch.is_empty() {
            continue;
        }
        let conn = match &mut ws {
            Some(conn) => conn,
            None => {
                let conn = crate::enduser::connect(state, row.workspace_id).await.map_err(|_| {
                    JobError::new(
                        "auth_disabled",
                        "End-user sign-in is not enabled for the workspace (no Workspace DB).",
                    )
                })?;
                ws.insert(conn)
            }
        };
        let (n, p) = users::insert(conn, &batch).await.map_err(|e| {
            tracing::warn!(error = ?e, import = %row.id, "importing users failed");
            JobError::new("internal", "Writing users to the Workspace DB failed.")
        })?;
        inserted += n;
        passwords += p;
    }
    Ok(users::cutover_summary(&reader.report, inserted, passwords))
}

async fn write_variables(
    state: &AppState,
    row: &ImportRow,
    prod: &repo::environments::EnvironmentRef,
) -> Result<Value, JobError> {
    let staged = repo::imports::staged_variables(&state.db, row.id).await?;
    let audit = audit_ctx(row);
    let mut tx = state.db.begin().await?;
    let (mut written, mut managed) = (Vec::new(), Vec::new());
    for var in &staged {
        let value = state.keyring.open(
            &var.value_key_id,
            &var.value_sealed,
            Aad::ImportVariable { import_id: row.id, key: &var.key },
        )?;
        let sealed = state.keyring.seal(&value, Aad::Variable { environment_id: prod.id, key: &var.key })?;
        drop(value);
        match repo::variables::upsert(&mut *tx, prod.id, &var.key, &sealed, &audit.actor).await? {
            None => managed.push(var.key.clone()),
            Some((_, created)) => {
                repo::audit::insert(
                    &mut *tx,
                    &audit
                        .event(Some(row.workspace_id), "variable.set")
                        .resource(Resource { kind: "variable", id: None, name: &var.key })
                        .project(row.project_id)
                        .meta(json!({
                            "environment_id": prod.id,
                            "environment_name": prod.name,
                            "key": var.key,
                            "created": created,
                            "import_id": row.id,
                        })),
                )
                .await?;
                written.push(var.key.clone());
            }
        }
    }
    tx.commit().await?;
    Ok(json!({ "written": written, "managed": managed }))
}

async fn add_domains(
    state: &AppState,
    row: &ImportRow,
    prod: &repo::environments::EnvironmentRef,
    report: &mut Report,
) -> Result<Value, JobError> {
    let Some(vercel) = report.vercel.as_mut() else { return Ok(json!([])) };
    let service_id = vercel.service.get("id").and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok());
    let audit = audit_ctx(row);
    let mut added = Vec::new();
    let mut tx = state.db.begin().await?;
    repo::compute::lock_environment(&mut tx, prod.id).await?;
    let names: Vec<String> = vercel.domains.iter().filter(|d| d.status == "staged").map(|d| d.name.clone()).collect();
    // Plain domains first, so a redirect finds its target.
    let mut order: Vec<&mut DomainReport> = vercel.domains.iter_mut().filter(|d| d.status == "staged").collect();
    order.sort_by_key(|d| d.redirect.is_some());
    // Already on production: added by an attempt that stopped before it
    // recorded the step (or by hand). Not added twice, not reported taken.
    let present: Vec<String> =
        repo::domains::of_environment(&mut *tx, prod.id).await?.into_iter().map(|d| d.hostname).collect();
    for domain in order {
        if present.iter().any(|h| h.eq_ignore_ascii_case(&domain.name)) {
            domain.status = "added".to_owned();
            added.push(domain.name.clone());
            continue;
        }
        let Some(service_id) = service_id else {
            domain.status = "invalid".to_owned();
            continue;
        };
        if repo::domains::count(&mut *tx, prod.id).await? >= DOMAINS_MAX as i64 {
            domain.status = "limit".to_owned();
            continue;
        }
        let redirect = domain.redirect.as_deref().filter(|r| names.iter().any(|n| n == r));
        let id = Uuid::now_v7();
        let token = new_opaque_token()?;
        let new = repo::domains::NewDomain {
            id,
            workspace_id: row.workspace_id,
            project_id: row.project_id,
            environment_id: prod.id,
            service_id,
            hostname: &domain.name,
            redirect_to: redirect,
            verification_token: &token,
        };
        // A savepoint per domain: a hostname taken elsewhere is reported,
        // the others are still added.
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match repo::domains::insert(&mut *sp, &new).await {
            Ok(()) => {
                repo::audit::insert(
                    &mut *sp,
                    &audit
                        .event(Some(row.workspace_id), "domain.added")
                        .resource(Resource::new("domain", id, &domain.name))
                        .project(row.project_id)
                        .meta(json!({
                            "environment_id": prod.id,
                            "service_id": service_id,
                            "redirect_to": redirect,
                            "import_id": row.id,
                        })),
                )
                .await?;
                sp.commit().await?;
                domain.status = "added".to_owned();
                added.push(domain.name.clone());
            }
            Err(err) if crate::error::unique_violation(&err).is_some() => {
                sp.rollback().await?;
                domain.status = "taken".to_owned();
            }
            Err(err) => return Err(err.into()),
        }
    }
    tx.commit().await?;
    Ok(json!({ "added": added }))
}

// ------------------------------------------------------------------ Biome

/// Counts the Aplikasi's data and writes the history tables into the
/// preview database (migration.md "MG-01: Biome").
async fn import_biome(state: &AppState, row: &ImportRow, lease: &Lease, report: &mut Report) -> Result<(), JobError> {
    let (source, sealed) = open_sealed(state, row)?;
    let prefix = sealed.biome_app.clone().ok_or_else(|| JobError::internal("Biome import without its app"))?;
    drop(sealed);
    let mut src = source::connect(state, &source).await?;
    source::snapshot(&mut src)
        .await
        .map_err(|_| JobError::new("source_invalid", "The source refused a read-only snapshot."))?;
    if report.biome.is_none() {
        let mut found = biome::survey(&mut src, &prefix).await?;
        found.ledger_enabled = crate::billing::ensure_ledger(state).is_ok();
        report.biome = Some(found);
        save(state, row, lease, report).await?;
    }
    let env_id = row
        .preview_environment_id
        .ok_or_else(|| JobError::new("database_not_ready", "The preview environment was deleted."))?;
    let db = repo::databases::for_environment(&state.db, env_id)
        .await?
        .ok_or_else(|| JobError::new("database_not_ready", "The preview environment has no database."))?;
    let mut dst = open_ready(state, lease, db.id, "target database").await?;
    // Before the cutover users are matched against the Workspace DB when
    // there is one; otherwise they keep their Biome ids.
    let mut ws = crate::enduser::connect(state, row.workspace_id).await.ok();
    let app = report.biome.as_ref().map(|b| b.app.clone()).unwrap_or_default();
    let check = || lease.check();
    biome::write_history(&mut src, &mut dst, ws.as_mut(), &app, &check).await?;
    dst.close().await;
    catalog::finish(&mut src).await;
    src.close().await;
    if let Some(b) = report.biome.as_mut() {
        b.history_written = true;
    }
    save(state, row, lease, report).await
}

/// The Biome steps of a cutover, each recorded and skipped on a retry.
async fn cutover_biome(
    state: &AppState,
    row: &ImportRow,
    lease: &Lease,
    prod: &repo::environments::EnvironmentRef,
    report: &mut Report,
    cut: &mut CutoverReport,
) -> Result<(), JobError> {
    let (source, sealed) = open_sealed(state, row)?;
    let prefix = sealed.biome_app.clone().ok_or_else(|| JobError::internal("Biome import without its app"))?;
    let ledger = sealed.biome_ledger.clone().unwrap_or_else(|| "saldo".to_owned());
    drop(sealed);
    let mut src = source::connect(state, &source).await?;
    source::snapshot(&mut src)
        .await
        .map_err(|_| JobError::new("source_invalid", "The source refused a read-only snapshot."))?;
    // A fresh read of the Aplikasi (its configuration may have changed).
    let app = biome::survey(&mut src, &prefix).await?.app;
    let mut ws = crate::enduser::connect(state, row.workspace_id).await.map_err(|_| {
        JobError::new("auth_disabled", "End-user sign-in is not enabled for the workspace (no Workspace DB).")
    })?;
    let check = || lease.check();
    if cut.biome_users.is_none() {
        cut.biome_users = Some(biome::write_users(state, row.workspace_id, &mut src, &mut ws, &check).await?);
        report.cutover = Some(cut.clone());
        save(state, row, lease, report).await?;
    }
    if cut.consents.is_none() {
        let consents = biome::write_consents(&mut src, &mut ws, &prefix, row.project_id, &check).await?;
        let settings = biome::apply_app(state, row.project_id, &app).await?;
        cut.consents = Some(json!({ "written": consents, "app": settings }));
        report.cutover = Some(cut.clone());
        save(state, row, lease, report).await?;
    }
    if cut.ledger.is_none() {
        let created = biome::ensure_ledger(state, row.workspace_id, &mut ws, &ledger, biome::ACTOR).await?;
        let mut done = biome::write_ledger(&mut src, &mut ws, &ledger, biome::ACTOR, &check).await?;
        done["created"] = json!(created);
        state.billing.forget_ledger(row.workspace_id, &ledger);
        cut.ledger = Some(done);
        report.cutover = Some(cut.clone());
        save(state, row, lease, report).await?;
    }
    if cut.entitlements.is_none() {
        let done = match app.plan_group.as_deref() {
            Some(group) => biome::write_entitlements(&mut src, &mut ws, group, row.project_id, prod.id, &check).await?,
            None => json!({ "written": 0 }),
        };
        cut.entitlements = Some(done);
        report.cutover = Some(cut.clone());
        save(state, row, lease, report).await?;
    }
    let database_id = ensure_database(state, row, prod).await?;
    let mut dst = open_ready(state, lease, database_id, "production database").await?;
    let history = biome::write_history(&mut src, &mut dst, Some(&mut ws), &app, &check).await?;
    dst.close().await;
    catalog::finish(&mut src).await;
    src.close().await;
    cut.history = Some(history);
    report.cutover = Some(cut.clone());
    save(state, row, lease, report).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_that_is_too_long_is_not_written() {
        let fits = |text: &str| serde_json::to_writer(Room(6), text).is_ok();
        assert!(fits("") && fits("four") && !fits("five5"));
    }
}
