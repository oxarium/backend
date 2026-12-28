//! Restoring a source catalog into a target database (migration.md
//! "What is restored"): one transaction on the target, as its `migration`
//! role, each statement under its own savepoint so a failing one is rolled
//! back alone and reported. Statements go through the extended protocol
//! (one statement per `Parse`): text read from the source can never become
//! a second statement. Table data is piped `COPY` to `COPY`, one message at
//! a time.

use std::borrow::Cow;
use std::collections::HashSet;

use super::JobError;
use super::access::{self, Api};
use super::catalog::{self, Catalog, Function, Table, View, ident, literal, qualified, valid_name};
use super::limits;
use super::names::Moved;
use super::report::{DatabaseReport, ExtensionReport, Policy, RoleReport, TableReport, clip, push};
use super::source::{self, SESSION_SETTINGS, Stream};
use crate::db::migrations::LOCKED_SCHEMAS;
use crate::db::pgwire::{CopyOut, PgConn, PgError};
use crate::domain::Extension;

/// Rounds of retrying functions and views that failed on a dependency.
const ROUNDS: usize = 4;
/// Roles of one policy that the report names.
const POLICY_ROLES_MAX: usize = 100;

/// Locks of a restore that are not for something it makes: on the roles that get rights, and on what the Data API's
/// triggers read.
const OTHER_LOCKS: usize = 100;
/// Locks of one extension that the restore makes itself ([`trusted_extensions`]): what its operators and types use.
const EXTENSION_LOCKS: usize = 20;
/// The advisory locks of [`fits`] are `(this, n)`: nobody else takes any there.
const LOCK_SPACE: i32 = 0x6f78_6131;

fn lost(err: PgError) -> JobError {
    tracing::warn!(error = %err, "import target connection failed");
    JobError::new("restore_failed", "The connection to the target database was lost.")
}

fn source_lost(err: PgError) -> JobError {
    tracing::warn!(error = %err, "import source connection failed");
    source::lost(&err)
}

/// Session settings on the target, then the transaction. The Data API's triggers give nothing by themselves in this
/// session (docs/data-api.md section 2), and what they say to each command is not read.
pub async fn begin<T: Stream>(dst: &mut PgConn<T>) -> Result<(), JobError> {
    dst.simple(SESSION_SETTINGS).await.map_err(lost)?;
    dst.simple(
        "SET lock_timeout = '30s'; SET check_function_bodies = off; SET client_min_messages = error; \
         SET oxarium.data_api_defaults = off",
    )
    .await
    .map_err(lost)?;
    dst.simple("BEGIN").await.map_err(lost)
}

/// Extensions installed in the target.
pub async fn installed_extensions<T: Stream>(dst: &mut PgConn<T>) -> Result<Vec<String>, JobError> {
    let result =
        dst.run(&["SELECT extname::text FROM pg_extension ORDER BY 1"], 0, 1_000, 1 << 20).await.map_err(lost)?;
    Ok(result.rows.into_iter().filter_map(|r| r.into_iter().next().flatten()).collect())
}

/// Whether the restore asks for an extension itself: it is not on the allow-list, and not a part of Supabase.
fn made_here(ext: &catalog::Extension) -> bool {
    let known = ext.name == "plpgsql" || Extension::parse(&ext.name).is_some();
    !known && valid_name(&ext.name) && !catalog::SUPABASE_EXTENSIONS.contains(&ext.name.as_str())
}

/// Makes those of the source's extensions that are not on the allow-list and that Postgres trusts the owner of a database
/// with, `uuid-ossp` most of all: part of the restore, so they go with it. Any other one is refused and stays away. They
/// are where the agent has the others: `=` is a name of `citext` and of `hstore`, and apart nobody knows whose it is.
pub async fn trusted_extensions<T: Stream>(
    dst: &mut PgConn<T>,
    cat: &Catalog,
    installed: &mut Vec<String>,
) -> Result<(), JobError> {
    for ext in cat.extensions.iter().filter(|e| made_here(e)) {
        if installed.contains(&ext.name) {
            continue;
        }
        let make = format!("CREATE EXTENSION {} SCHEMA extensions", ident(&ext.name));
        match dst.run(&["SAVEPOINT oxa_step", &make, "RELEASE SAVEPOINT oxa_step"], 0, 0, 0).await {
            Ok(_) => installed.push(ext.name.clone()),
            Err(PgError::Server(e)) => {
                tracing::debug!(extension = %ext.name, error = %e.message, "not made in the target");
                dst.simple("ROLLBACK TO SAVEPOINT oxa_step").await.map_err(lost)?;
            }
            Err(other) => return Err(lost(other)),
        }
    }
    Ok(())
}

/// Tables already in the target's `schemas` (a cutover refuses to write
/// over them).
pub async fn existing_tables<T: Stream>(dst: &mut PgConn<T>, schemas: &[String]) -> Result<u64, JobError> {
    if schemas.is_empty() {
        return Ok(0);
    }
    let list: Vec<String> = schemas.iter().map(|s| literal(s)).collect();
    let sql = format!(
        "SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p') AND n.nspname = ANY (ARRAY[{}]::text[])",
        list.join(", ")
    );
    let result = dst.run(&[&sql], 0, 1, 1024).await.map_err(lost)?;
    Ok(result.rows.first().and_then(|r| r.first().cloned().flatten()).and_then(|n| n.parse().ok()).unwrap_or(0))
}

/// Schemas the restore writes: the source's, minus our locked ones.
pub fn restored_schemas(cat: &Catalog) -> Vec<String> {
    cat.schemas.iter().filter(|s| !LOCKED_SCHEMAS.contains(&s.as_str()) && valid_name(s)).cloned().collect()
}

/// The parts of the report that come from the catalog alone: extensions, roles, what is not carried over, and the rules
/// for visitors as they are at the source. With the Data API off they stay there, and all that visitors reached is
/// closed.
pub fn describe(cat: &Catalog, installed: &[String], api: &Api) -> DatabaseReport {
    let mut r = DatabaseReport { schemas: restored_schemas(cat), ..DatabaseReport::default() };
    for ext in &cat.extensions {
        let status = if ext.name == "plpgsql" {
            "builtin"
        } else if installed.contains(&ext.name) {
            "installed"
        } else if Extension::parse(&ext.name).is_some() {
            "pending"
        } else {
            "not_allowed"
        };
        let item = ExtensionReport {
            name: ext.name.clone(),
            version: ext.version.clone(),
            status: status.to_owned(),
            supabase: catalog::SUPABASE_EXTENSIONS.contains(&ext.name.as_str()),
        };
        push(&mut r.extensions, &mut r.truncated, item);
    }
    for schema in &cat.schemas {
        if !r.schemas.contains(schema) {
            r.skip("schema", schema.clone(), "reserved_schema");
        }
    }
    for schema in &cat.supabase_schemas {
        r.skip("schema", schema.clone(), "managed by Supabase");
    }
    r.rls.exposed = api.schemas.clone();
    r.rls.policy_counts.total = cat.policies.len() as u64;
    for t in &cat.tables {
        let name = format!("{}.{}", t.schema, t.name);
        if t.force {
            push(&mut r.rls.forced, &mut r.truncated, name.clone());
        }
        if t.rls {
            push(&mut r.rls.tables, &mut r.truncated, name);
        }
    }
    for p in &cat.policies {
        r.truncated |= p.roles.len() > POLICY_ROLES_MAX;
        let item = Policy {
            schema: p.schema.clone(),
            table: p.table.clone(),
            name: p.name.clone(),
            command: p.command.clone(),
            permissive: p.permissive,
            roles: p.roles.iter().take(POLICY_ROLES_MAX).cloned().collect(),
            using: p.using.as_deref().map(clip),
            with_check: p.with_check.as_deref().map(clip),
            status: None,
            error: None,
        };
        push(&mut r.rls.policies, &mut r.truncated, item);
    }
    if api.enabled {
        limits::describe(&mut r, cat, api);
    } else {
        access::describe_closed(&mut r.rls, &mut r.truncated, &cat.access, api);
    }
    r.roles.push(RoleReport { source: "postgres".to_owned(), mapped_to: "migration".to_owned(), grants: 0 });
    for source in ["authenticated", "anon", "service_role", "supabase_read_only_user"] {
        let mapped = match source {
            "supabase_read_only_user" => "readonly",
            _ if api.enabled => source,
            _ => "app",
        };
        let grants = cat.grants.iter().find(|g| g.grantee == source).map_or(0, |g| g.grants);
        r.roles.push(RoleReport { source: source.to_owned(), mapped_to: mapped.to_owned(), grants });
    }
    for t in &cat.types {
        if t.kind != "e" {
            let kind = match t.kind.as_str() {
                "d" => "domain",
                "c" => "composite type",
                _ => "range type",
            };
            r.skip("type", format!("{}.{}", t.schema, t.name), format!("{kind}s are not restored"));
        }
    }
    for t in &cat.tables {
        let why = if t.partition {
            Some("partitions are not restored")
        } else if t.kind == "p" {
            Some("partitioned tables are not restored")
        } else if t.kind == "f" {
            Some("foreign tables are not restored")
        } else {
            None
        };
        if let Some(why) = why {
            r.skip("table", format!("{}.{}", t.schema, t.name), why);
        }
    }
    for f in &cat.functions {
        if !supported_function(f) {
            let why = match f.kind.as_str() {
                "a" => "aggregates are not restored".to_owned(),
                "w" => "window functions are not restored".to_owned(),
                _ => format!("language {} is not restored", f.language),
            };
            r.skip("function", format!("{}.{}({})", f.schema, f.name, f.args), why);
        }
    }
    for u in &cat.unsupported {
        r.skip(&u.kind, u.name.clone(), u.reason.clone());
    }
    r
}

fn supported_function(f: &Function) -> bool {
    matches!(f.kind.as_str(), "f" | "p") && matches!(f.language.as_str(), "sql" | "plpgsql") && f.def.is_some()
}

fn restorable_table(t: &Table) -> bool {
    t.kind == "r" && !t.partition
}

/// The locks that a restore of `cat` holds at its end, as Postgres 18 keeps them until the commit of what a transaction
/// makes: a table or view and the type of its rows, two more where long values are stored apart, an index, a sequence, a
/// type, a key and its index, a reference to another table. Also a function that one of these uses or whose rights are
/// set, and a schema.
pub fn locks(cat: &Catalog) -> usize {
    let schemas: HashSet<String> = restored_schemas(cat).into_iter().collect();
    let here = |schema: &String| schemas.contains(schema);
    let stored = |toast: bool| if toast { 4 } else { 2 };
    let tables = cat.tables.iter().filter(|t| restorable_table(t) && here(&t.schema)).map(|t| stored(t.toast));
    let views = cat.views.iter().filter(|v| here(&v.schema)).map(|v| stored(v.toast));
    let constraints = cat.constraints.iter().filter(|c| here(&c.schema)).map(|c| match c.kind.as_str() {
        "p" | "u" | "x" => 2,
        "f" => 1,
        _ => 0,
    });
    let indexes = cat.indexes.iter().filter(|i| here(&i.schema)).count();
    let sequences = cat.sequences.iter().filter(|s| here(&s.schema)).count();
    let types = cat.types.iter().filter(|t| t.kind == "e" && here(&t.schema)).count();
    let functions = cat.functions.iter().filter(|f| supported_function(f) && here(&f.schema)).count();
    // Two sequences and a function for each, where Realtime is on. And the table of the channels with the function that
    // its policies ask.
    let told = 3 * cat.realtime.len() + 2 * usize::from(cat.policies.iter().any(|p| p.schema == "realtime"));
    let stores = tables.sum::<usize>() + views.sum::<usize>() + constraints.sum::<usize>() + indexes + sequences;
    let extensions = cat.extensions.iter().filter(|e| made_here(e)).count() * EXTENSION_LOCKS;
    schemas.len() + stores + types + functions + told + extensions + OTHER_LOCKS
}

/// Refuses a catalog that is too large for the target, before anything of it is written: a restore whose locks Postgres
/// has no room for would lose its last statements, after all of the data. One statement takes as many, of a kind that
/// nobody waits for, and gives them back.
pub async fn fits<T: Stream>(dst: &mut PgConn<T>, cat: &Catalog) -> Result<(), JobError> {
    let locks = locks(cat);
    let sql = format!(
        "SELECT pg_catalog.count(*) FROM pg_catalog.generate_series(1, {locks}) n \
         WHERE pg_catalog.pg_try_advisory_xact_lock_shared({LOCK_SPACE}, n)"
    );
    match dst.run(&[&sql], 0, 1, 1024).await {
        Ok(_) => Ok(()),
        // `out_of_memory`: of the server's shared memory, where the locks of all sessions are.
        Err(PgError::Server(e)) if e.code == "53200" => {
            let tables = cat.tables.iter().filter(|t| restorable_table(t)).count();
            Err(JobError::new(
                "target_too_small",
                &format!(
                    "A restore is one transaction, and with {tables} tables and what belongs to them this one needs \
                     {locks} locks: more than the target database has room for. Delete at the source what the app does \
                     not use, then import again."
                ),
            ))
        }
        Err(other) => Err(lost(other)),
    }
}

/// `GENERATED … AS IDENTITY`, `GENERATED ALWAYS AS (…) STORED|VIRTUAL`.
fn create_table(t: &Table) -> String {
    let columns: Vec<String> = t
        .columns
        .iter()
        .map(|c| {
            let mut s = format!("{} {}", ident(&c.name), c.type_name);
            if let Some(collation) = &c.collation {
                s.push_str(&format!(" COLLATE {collation}"));
            }
            if let (Some(expr), "s" | "v") = (&c.default, c.generated.as_str()) {
                let kind = if c.generated == "s" { "STORED" } else { "VIRTUAL" };
                s.push_str(&format!(" GENERATED ALWAYS AS ({expr}) {kind}"));
            }
            match c.identity.as_str() {
                "a" => s.push_str(" GENERATED ALWAYS AS IDENTITY"),
                "d" => s.push_str(" GENERATED BY DEFAULT AS IDENTITY"),
                _ => {}
            }
            if c.not_null {
                s.push_str(" NOT NULL");
            }
            s
        })
        .collect();
    let unlogged = if t.persistence == "u" { "UNLOGGED " } else { "" };
    format!("CREATE {unlogged}TABLE {} ({})", qualified(&t.schema, &t.name), columns.join(", "))
}

/// Whether Postgres reads this as true or false; it keeps an option as somebody wrote it (`security_invoker=1`).
fn boolean(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    let starts = |word: &str, least: usize| value.len() >= least && word.starts_with(&value);
    matches!(value.as_str(), "0" | "1")
        || [("true", 1), ("false", 1), ("yes", 1), ("no", 1), ("on", 2), ("off", 2)].iter().any(|(w, n)| starts(w, *n))
}

fn view_options(options: Option<&Vec<String>>) -> String {
    let allowed: Vec<&str> = options
        .into_iter()
        .flatten()
        .map(String::as_str)
        .filter(|o| match o.split_once('=') {
            Some(("security_invoker" | "security_barrier", value)) => boolean(value),
            Some(("check_option", value)) => matches!(value, "local" | "cascaded"),
            _ => false,
        })
        .collect();
    if allowed.is_empty() { String::new() } else { format!(" WITH ({})", allowed.join(", ")) }
}

fn create_view(v: &View) -> String {
    let body = v.def.trim().trim_end_matches(';').trim_end();
    if v.materialized {
        format!("CREATE MATERIALIZED VIEW {} AS {body} WITH DATA", qualified(&v.schema, &v.name))
    } else {
        format!("CREATE VIEW {}{} AS {body}", qualified(&v.schema, &v.name), view_options(v.options.as_ref()))
    }
}

/// A full definition from the source starts as expected (defence in depth:
/// the protocol already allows only one statement).
fn starts_with_any(def: &str, prefixes: &[&str]) -> bool {
    let head = def.trim_start();
    prefixes.iter().any(|p| head.get(..p.len()).is_some_and(|start| start.eq_ignore_ascii_case(p)))
}

pub struct Restorer<'a, S, T> {
    pub src: &'a mut PgConn<S>,
    pub dst: &'a mut PgConn<T>,
    pub report: DatabaseReport,
    schemas: HashSet<String>,
    /// The source's extensions that are elsewhere here.
    pub(super) moved: Moved,
    /// `schema.name` of the tables created.
    created: HashSet<(String, String)>,
    /// The functions that came, by their oid at the source.
    pub(super) functions: HashSet<u32>,
    /// Policies of private channels came.
    pub(super) channels: bool,
}

impl<'a, S: Stream, T: Stream> Restorer<'a, S, T> {
    pub fn new(src: &'a mut PgConn<S>, dst: &'a mut PgConn<T>, report: DatabaseReport) -> Self {
        let schemas = report.schemas.iter().cloned().collect();
        Self {
            src,
            dst,
            report,
            schemas,
            moved: Moved::default(),
            created: HashSet::new(),
            functions: HashSet::new(),
            channels: false,
        }
    }

    /// One statement under a savepoint: `Ok(Ok(()))`, or the server's
    /// message after rolling it back.
    pub(super) async fn exec(&mut self, sql: &str) -> Result<Result<(), String>, JobError> {
        self.exec_all(&[sql]).await
    }

    /// [`Self::exec`] of statements that go together.
    pub(super) async fn exec_all(&mut self, statements: &[&str]) -> Result<Result<(), String>, JobError> {
        let written: Vec<Cow<'_, str>> = statements.iter().map(|sql| self.moved.written(sql)).collect();
        let mut step = vec!["SAVEPOINT oxa_step"];
        step.extend(written.iter().map(|sql| &**sql));
        step.push("RELEASE SAVEPOINT oxa_step");
        match self.dst.run(&step, 0, 0, 0).await {
            Ok(_) => Ok(Ok(())),
            Err(PgError::Server(e)) => {
                self.dst.simple("ROLLBACK TO SAVEPOINT oxa_step").await.map_err(lost)?;
                Ok(Err(e.message))
            }
            Err(other) => Err(lost(other)),
        }
    }

    /// [`Self::exec`], counting a success under `kind` and reporting a failure.
    pub(super) async fn step(&mut self, kind: &str, name: &str, sql: &str) -> Result<bool, JobError> {
        match self.exec(sql).await? {
            Ok(()) => {
                self.report.count(kind);
                Ok(true)
            }
            Err(message) => {
                self.report.fail(kind, name, &message);
                Ok(false)
            }
        }
    }

    fn in_scope(&self, schema: &str, name: &str) -> bool {
        self.schemas.contains(schema) && valid_name(name)
    }

    pub(super) fn table_exists(&self, schema: &str, table: &str) -> bool {
        self.created.contains(&(schema.to_owned(), table.to_owned()))
    }

    /// Everything, in dependency order; the caller commits.
    pub async fn run(&mut self, cat: &Catalog) -> Result<(), JobError> {
        let extensions = "SELECT jsonb_build_array(e.extname, n.nspname) \
                          FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace";
        let here: Vec<(String, String)> = access::ask(self.dst, extensions).await?;
        self.moved = Moved::new(&cat.members, &here.into_iter().collect());
        let schemas: Vec<String> = self.report.schemas.clone();
        for schema in &schemas {
            if schema != "public" {
                self.step("schemas", schema, &format!("CREATE SCHEMA IF NOT EXISTS {}", ident(schema))).await?;
            }
        }
        for t in cat.types.iter().filter(|t| t.kind == "e") {
            if !self.in_scope(&t.schema, &t.name) {
                continue;
            }
            let labels: Vec<String> = t.labels.iter().flatten().map(|l| literal(l)).collect();
            let sql = format!("CREATE TYPE {} AS ENUM ({})", qualified(&t.schema, &t.name), labels.join(", "));
            self.step("enums", &format!("{}.{}", t.schema, t.name), &sql).await?;
        }
        for s in cat.sequences.iter().filter(|s| !s.identity) {
            if !self.in_scope(&s.schema, &s.name) {
                continue;
            }
            let Some(kind) = ["smallint", "integer", "bigint"].into_iter().find(|k| *k == s.type_name) else {
                self.report.skip("sequence", format!("{}.{}", s.schema, s.name), "unexpected type");
                continue;
            };
            let sql = format!(
                "CREATE SEQUENCE {} AS {kind} INCREMENT BY {} MINVALUE {} MAXVALUE {} START WITH {} CACHE {}{}",
                qualified(&s.schema, &s.name),
                s.increment,
                s.min,
                s.max,
                s.start,
                s.cache.max(1),
                if s.cycle { " CYCLE" } else { " NO CYCLE" }
            );
            self.step("sequences", &format!("{}.{}", s.schema, s.name), &sql).await?;
        }
        // Tables: a table whose column needs a function (a generated
        // column) is tried again after the functions.
        let mut later: Vec<&Table> = Vec::new();
        for t in cat.tables.iter().filter(|t| restorable_table(t)) {
            if !self.in_scope(&t.schema, &t.name) || t.columns.iter().any(|c| !valid_name(&c.name)) {
                self.report.skip("table", format!("{}.{}", t.schema, t.name), "invalid_name");
                continue;
            }
            match self.exec(&create_table(t)).await? {
                Ok(()) => {
                    self.report.count("tables");
                    self.created.insert((t.schema.clone(), t.name.clone()));
                }
                Err(_) => later.push(t),
            }
        }
        let mut functions: Vec<&Function> =
            cat.functions.iter().filter(|f| supported_function(f) && self.in_scope(&f.schema, &f.name)).collect();
        let mut failures = self.functions_pass(&mut functions).await?;
        for t in later {
            let name = format!("{}.{}", t.schema, t.name);
            if self.step("tables", &name, &create_table(t)).await? {
                self.created.insert((t.schema.clone(), t.name.clone()));
            }
        }
        for s in cat.sequences.iter().filter(|s| !s.identity) {
            let (Some(schema), Some(table), Some(column)) = (&s.owned_schema, &s.owned_table, &s.owned_column) else {
                continue;
            };
            if self.in_scope(&s.schema, &s.name) && self.table_exists(schema, table) {
                let sql = format!(
                    "ALTER SEQUENCE {} OWNED BY {}.{}",
                    qualified(&s.schema, &s.name),
                    qualified(schema, table),
                    ident(column)
                );
                if let Err(message) = self.exec(&sql).await? {
                    self.report.fail("sequence", format!("{}.{}", s.schema, s.name), &message);
                }
            }
        }
        for t in &cat.tables {
            if !self.table_exists(&t.schema, &t.name) {
                continue;
            }
            for c in &t.columns {
                let Some(expr) = c.default.as_deref().filter(|_| c.generated.is_empty() && c.identity.is_empty())
                else {
                    continue;
                };
                let sql = format!(
                    "ALTER TABLE {} ALTER COLUMN {} SET DEFAULT {expr}",
                    qualified(&t.schema, &t.name),
                    ident(&c.name)
                );
                self.step("defaults", &format!("{}.{}.{}", t.schema, t.name, c.name), &sql).await?;
            }
        }
        for t in &cat.tables {
            if !restorable_table(t) || !self.in_scope(&t.schema, &t.name) {
                continue;
            }
            let created = self.table_exists(&t.schema, &t.name);
            let entry = if created {
                self.copy(t).await?
            } else {
                TableReport {
                    schema: t.schema.clone(),
                    name: t.name.clone(),
                    status: "failed".to_owned(),
                    rows_read: None,
                    rows_written: None,
                    error: Some("the table could not be created".to_owned()),
                }
            };
            push(&mut self.report.tables, &mut self.report.truncated, entry);
        }
        for s in &cat.sequences {
            let Some(last) = s.last_value else { continue };
            if !self.in_scope(&s.schema, &s.name) {
                continue;
            }
            let sql = if s.identity {
                let (Some(schema), Some(table), Some(column)) = (&s.owned_schema, &s.owned_table, &s.owned_column)
                else {
                    continue;
                };
                if !self.table_exists(schema, table) {
                    continue;
                }
                format!(
                    "SELECT setval(pg_get_serial_sequence({}, {}), {last}, true)",
                    literal(&qualified(schema, table)),
                    literal(column)
                )
            } else {
                format!("SELECT setval({}, {last}, true)", literal(&qualified(&s.schema, &s.name)))
            };
            if let Err(message) = self.exec(&sql).await? {
                self.report.fail("sequence_value", format!("{}.{}", s.schema, s.name), &message);
            }
        }
        for c in &cat.constraints {
            if !self.table_exists(&c.schema, &c.table) || !valid_name(&c.name) {
                continue;
            }
            let name = format!("{}.{}.{}", c.schema, c.table, c.name);
            if let Some(foreign) = c.foreign_schema.as_deref().filter(|f| !self.schemas.contains(*f)) {
                self.report.skip("constraint", name, format!("references the {foreign} schema, which is not imported"));
                continue;
            }
            let sql =
                format!("ALTER TABLE {} ADD CONSTRAINT {} {}", qualified(&c.schema, &c.table), ident(&c.name), c.def);
            self.step("constraints", &name, &sql).await?;
        }
        for i in cat.indexes.iter().filter(|i| !i.on_view) {
            if self.table_exists(&i.schema, &i.table) {
                self.index(&i.schema, &i.name, &i.def).await?;
            }
        }
        // Views and the functions still failing, until nothing moves.
        let mut views: Vec<&View> = cat.views.iter().filter(|v| self.in_scope(&v.schema, &v.name)).collect();
        let mut view_failures: Vec<String> = Vec::new();
        for _ in 0..ROUNDS {
            let before = views.len() + functions.len();
            view_failures.clear();
            let mut still = Vec::new();
            for v in views {
                match self.exec(&create_view(v)).await? {
                    Ok(()) => self.report.count("views"),
                    Err(message) => {
                        view_failures.push(message);
                        still.push(v);
                    }
                }
            }
            views = still;
            failures = self.functions_pass(&mut functions).await?;
            if views.len() + functions.len() == before || (views.is_empty() && functions.is_empty()) {
                break;
            }
        }
        for (v, message) in views.iter().zip(view_failures.iter()) {
            self.report.fail("view", format!("{}.{}", v.schema, v.name), message);
        }
        for (f, message) in functions.iter().zip(failures.iter()) {
            self.report.fail("function", format!("{}.{}({})", f.schema, f.name, f.args), message);
        }
        for i in cat.indexes.iter().filter(|i| i.on_view) {
            if self.in_scope(&i.schema, &i.table) {
                self.index(&i.schema, &i.name, &i.def).await?;
            }
        }
        for t in &cat.triggers {
            if !self.in_scope(&t.schema, &t.table) {
                continue;
            }
            let name = format!("{}.{}.{}", t.schema, t.table, t.name);
            if !starts_with_any(&t.def, &["CREATE TRIGGER ", "CREATE CONSTRAINT TRIGGER "]) {
                self.report.skip("trigger", name, "unexpected definition");
                continue;
            }
            self.step("triggers", &name, &t.def).await?;
        }
        Ok(())
    }

    /// Tries every pending function once; keeps the failures (and returns
    /// their messages, in the same order).
    async fn functions_pass(&mut self, pending: &mut Vec<&Function>) -> Result<Vec<String>, JobError> {
        let mut still = Vec::new();
        let mut messages = Vec::new();
        for f in pending.drain(..) {
            let def = f.def.as_deref().unwrap_or_default();
            if !starts_with_any(def, &["CREATE OR REPLACE FUNCTION ", "CREATE OR REPLACE PROCEDURE "]) {
                self.report.skip("function", format!("{}.{}({})", f.schema, f.name, f.args), "unexpected definition");
                continue;
            }
            let path = f.path.as_deref().and_then(|path| self.moved.path(path)).map(|path| {
                format!("ALTER ROUTINE {}({}) SET search_path TO {path}", qualified(&f.schema, &f.name), f.args)
            });
            let mut statements = vec![def];
            statements.extend(path.as_deref());
            match self.exec_all(&statements).await? {
                Ok(()) => {
                    self.report.count("functions");
                    self.functions.insert(f.oid);
                }
                Err(message) => {
                    messages.push(message);
                    still.push(f);
                }
            }
        }
        *pending = still;
        Ok(messages)
    }

    async fn index(&mut self, schema: &str, name: &str, def: &str) -> Result<(), JobError> {
        let label = format!("{schema}.{name}");
        if !starts_with_any(def, &["CREATE INDEX ", "CREATE UNIQUE INDEX "]) {
            self.report.skip("index", label, "unexpected definition");
            return Ok(());
        }
        self.step("indexes", &label, def).await.map(|_| ())
    }

    /// Pipes one table's rows; a failure on either side is reported and
    /// rolled back to the savepoints, the import goes on.
    async fn copy(&mut self, t: &Table) -> Result<TableReport, JobError> {
        let mut entry = TableReport {
            schema: t.schema.clone(),
            name: t.name.clone(),
            status: "imported".to_owned(),
            rows_read: Some(0),
            rows_written: Some(0),
            error: None,
        };
        let columns: Vec<String> =
            t.columns.iter().filter(|c| c.generated.is_empty()).map(|c| ident(&c.name)).collect();
        if columns.is_empty() {
            return Ok(entry);
        }
        let target = format!("{} ({})", qualified(&t.schema, &t.name), columns.join(", "));
        self.src.simple("SAVEPOINT oxa_read").await.map_err(source_lost)?;
        self.dst.simple("SAVEPOINT oxa_copy").await.map_err(lost)?;
        let failed = |entry: &mut TableReport, error: String| {
            entry.status = "failed".to_owned();
            entry.error = Some(clip(&error));
        };
        if let Err(e) = self.dst.copy_in_start(&format!("COPY {target} FROM STDIN")).await {
            let PgError::Server(e) = e else { return Err(lost(e)) };
            self.dst.simple("ROLLBACK TO SAVEPOINT oxa_copy").await.map_err(lost)?;
            self.src.simple("RELEASE SAVEPOINT oxa_read").await.map_err(source_lost)?;
            failed(&mut entry, e.message);
            entry.rows_written = None;
            return Ok(entry);
        }
        let read = match self.src.copy_out_start(&format!("COPY {target} TO STDOUT")).await {
            Ok(()) => self.pipe().await?,
            Err(PgError::Server(e)) => Err(e.message),
            Err(other) => return Err(source_lost(other)),
        };
        match read {
            Ok(rows) => {
                entry.rows_read = Some(rows);
                match self.dst.copy_in_finish().await {
                    Ok(written) => {
                        entry.rows_written = Some(written);
                        self.dst.simple("RELEASE SAVEPOINT oxa_copy").await.map_err(lost)?;
                    }
                    Err(PgError::Server(e)) => {
                        self.dst.simple("ROLLBACK TO SAVEPOINT oxa_copy").await.map_err(lost)?;
                        entry.rows_written = Some(0);
                        failed(&mut entry, e.message);
                    }
                    Err(other) => return Err(lost(other)),
                }
                self.src.simple("RELEASE SAVEPOINT oxa_read").await.map_err(source_lost)?;
            }
            Err(message) => {
                self.dst.copy_in_fail("the source failed").await.map_err(lost)?;
                self.dst.simple("ROLLBACK TO SAVEPOINT oxa_copy").await.map_err(lost)?;
                self.src.simple("ROLLBACK TO SAVEPOINT oxa_read").await.map_err(source_lost)?;
                entry.rows_read = None;
                entry.rows_written = Some(0);
                failed(&mut entry, format!("could not read: {message}"));
            }
        }
        Ok(entry)
    }

    /// Source rows into the open `COPY … FROM STDIN`: `Ok(Ok(rows))`, or the
    /// source's error message.
    async fn pipe(&mut self) -> Result<Result<u64, String>, JobError> {
        loop {
            match self.src.copy_out_next().await {
                Ok(CopyOut::Data(row)) => self.dst.copy_in_data(&row).await.map_err(lost)?,
                Ok(CopyOut::Done(rows)) => return Ok(Ok(rows)),
                Err(PgError::Server(e)) => return Ok(Err(e.message)),
                Err(other) => return Err(source_lost(other)),
            }
        }
    }
}

/// Commits the target transaction.
pub async fn commit<T: Stream>(dst: &mut PgConn<T>) -> Result<(), JobError> {
    dst.simple("COMMIT").await.map_err(|e| match e {
        PgError::Server(e) => {
            JobError::new("restore_failed", &format!("The restore could not commit: {}", clip(&e.message)))
        }
        other => lost(other),
    })
}

/// The id of the restore's transaction: after a commit whose answer did not come it tells what became of it
/// ([`was_committed`]).
pub async fn transaction<T: Stream>(dst: &mut PgConn<T>) -> Result<String, JobError> {
    let found = dst.run(&["SELECT pg_catalog.pg_current_xact_id()::text"], 0, 1, 1024).await.map_err(lost)?;
    let id = found.rows.into_iter().next().and_then(|row| row.into_iter().next().flatten());
    id.ok_or_else(|| JobError::internal("a transaction without an id"))
}

/// Whether the server committed that transaction. `None`: it still runs there.
pub async fn was_committed<T: Stream>(dst: &mut PgConn<T>, id: &str) -> Result<Option<bool>, JobError> {
    let sql = format!("SELECT pg_catalog.pg_xact_status({}::pg_catalog.xid8)", literal(id));
    match dst.run(&[&sql], 0, 1, 1024).await {
        Ok(found) => {
            let status = found.rows.into_iter().next().and_then(|row| row.into_iter().next().flatten());
            Ok(match status.as_deref() {
                Some("in progress") => None,
                ended => Some(ended == Some("committed")),
            })
        }
        // It has not come that far: the server was set back to a time before the restore.
        Err(PgError::Server(e)) if e.code == "22023" => Ok(Some(false)),
        Err(other) => Err(lost(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imports::catalog::{Column, PolicyRow};

    fn column(name: &str, ty: &str) -> Column {
        Column {
            name: name.to_owned(),
            type_name: ty.to_owned(),
            not_null: false,
            default: None,
            identity: String::new(),
            generated: String::new(),
            collation: None,
        }
    }

    #[test]
    fn a_report_names_some_of_a_policys_roles() {
        let policy = PolicyRow {
            schema: "public".to_owned(),
            table: "notes".to_owned(),
            name: "own".to_owned(),
            permissive: true,
            roles: vec!["reader".to_owned(); POLICY_ROLES_MAX + 1],
            everybody: false,
            here: Vec::new(),
            command: "SELECT".to_owned(),
            using: None,
            with_check: None,
        };
        let api = Api { enabled: true, schemas: Vec::new(), ..Api::default() };
        let report = describe(&Catalog { policies: vec![policy], ..Catalog::default() }, &[], &api);
        assert_eq!((report.rls.policies[0].roles.len(), report.truncated), (POLICY_ROLES_MAX, true));
    }

    #[test]
    fn statements_quote_every_identifier() {
        let mut id = column("id", "bigint");
        id.identity = "a".to_owned();
        id.not_null = true;
        let mut total = column("total", "numeric(10,2)");
        total.generated = "s".to_owned();
        total.default = Some("(price * 2)".to_owned());
        let table = Table {
            schema: "public".to_owned(),
            name: "odd \"name\"".to_owned(),
            kind: "r".to_owned(),
            persistence: "u".to_owned(),
            rls: true,
            force: false,
            partition: false,
            toast: false,
            columns: vec![id, total],
        };
        assert_eq!(
            create_table(&table),
            "CREATE UNLOGGED TABLE \"public\".\"odd \"\"name\"\"\" (\"id\" bigint GENERATED ALWAYS AS IDENTITY NOT NULL, \
             \"total\" numeric(10,2) GENERATED ALWAYS AS ((price * 2)) STORED)"
        );
        assert_eq!(literal("it's"), "'it''s'");
        let view = View {
            schema: "public".to_owned(),
            name: "v".to_owned(),
            materialized: false,
            toast: false,
            def: " SELECT 1;".to_owned(),
            options: Some(vec!["security_invoker=true".to_owned(), "evil=1); DROP".to_owned()]),
        };
        assert_eq!(create_view(&view), "CREATE VIEW \"public\".\"v\" WITH (security_invoker=true) AS SELECT 1");
        for written in ["1", "0", "on", "OFF", "yes", "t", "Fal"] {
            let options = vec![format!("security_invoker={written}")];
            assert_eq!(view_options(Some(&options)), format!(" WITH (security_invoker={written})"));
        }
        for other in ["", "o", "2", "true) AS SELECT 1; --", "tru e"] {
            assert_eq!(view_options(Some(&vec![format!("security_invoker={other}")])), "", "{other}");
        }
        assert!(starts_with_any("  create index i ON t (a)", &["CREATE INDEX "]));
        assert!(!starts_with_any("DROP TABLE t", &["CREATE INDEX "]));
        // Whoever answers as a source may answer anything: here the word ends within a character.
        assert!(!starts_with_any("CREATE INDEX\u{20ac} i", &["CREATE INDEX "]));
    }
}
