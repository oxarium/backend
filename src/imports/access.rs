//! What visitors may do (migration.md "Rules for visitors"): the rights of `anon`, `authenticated`, `service_role` and
//! `PUBLIC` on the objects of some schemas, asked with the same questions at the source and in the target. The restore
//! gives in the target what the source's roles held and then reads the target again. That answer decides, not what was
//! given: more than at the source ends the restore, less stands in the report.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::JobError;
use super::catalog::{Catalog, PolicyRow, ident, literal, not_extension_member, qualified};
use super::report::{Closed, Lost, NAMES_MAX, RlsReport, ServerClosed, VisitorFunction, Waiting, clip, push};
use super::restore::Restorer;
use super::source::Stream;
use crate::db::pgwire::{PgConn, PgError};
use crate::repo::data_api::DataApiRow;

/// Whose rights come over, in the order of every `[_; 4]` here. The last is everybody.
const ROLES: [&str; 4] = ["anon", "authenticated", "service_role", "public"];
const ANON: usize = 0;
const SIGNED_IN: usize = 1;
const SERVICE: usize = 2;
const PUBLIC: usize = 3;
/// Those that have a name, and those of them that come without the project's own key.
const NAMED: [usize; 3] = [ANON, SIGNED_IN, SERVICE];
const VISITORS: [usize; 2] = [ANON, SIGNED_IN];

/// What a grant on a table or view may say, bit by bit.
const KINDS: [&str; 4] = ["SELECT", "INSERT", "UPDATE", "DELETE"];
const SELECT: u8 = 1;
const INSERT: u8 = 2;
/// `USAGE` among the bits of a sequence.
const USAGE: u8 = 1;

/// Objects in one `GRANT` or `REVOKE`. The target's event trigger reads its whole catalogue once for each command.
const BATCH: usize = 100;
/// Most that one answer of the target's catalogue holds.
const ANSWER_ROWS: u32 = 40_000;
const ANSWER_MAX: usize = 32 * 1024 * 1024;

/// The project's Data API, as far as an import has to know it.
#[derive(Clone, Debug)]
pub struct Api {
    pub enabled: bool,
    /// The schemas that it exposes, or would expose.
    pub schemas: Vec<String>,
    /// Realtime is on: it tells of changes.
    pub realtime: bool,
    /// How long a request of a visitor, of a signed-in user and with the secret key may take.
    pub anon_ms: u64,
    pub user_ms: u64,
    pub server_ms: u64,
}

impl From<DataApiRow> for Api {
    fn from(row: DataApiRow) -> Self {
        let ms = |set: i32| u64::try_from(set).unwrap_or_default();
        Self {
            enabled: row.enabled,
            schemas: row.schemas,
            realtime: row.realtime,
            anon_ms: ms(row.anon_timeout_ms),
            user_ms: ms(row.user_timeout_ms),
            server_ms: ms(row.server_timeout_ms),
        }
    }
}

/// That of a project which has never set anything.
impl Default for Api {
    fn default() -> Self {
        DataApiRow::defaults(Uuid::nil()).into()
    }
}

impl Api {
    pub(super) fn exposes(&self, schema: &str) -> bool {
        self.schemas.iter().any(|s| s == schema)
    }

    /// Whether it is what it was when `rls` was written: whoever approves the cutover has read there what visitors reach.
    pub fn is_that_of(&self, rls: &RlsReport) -> bool {
        let set = |names: &[String]| names.iter().cloned().collect::<BTreeSet<String>>();
        self.enabled == rls.carried && (!self.enabled || set(&self.schemas) == set(&rls.exposed))
    }
}

/// What one role may do on a table or view, in bits of [`KINDS`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Rights {
    pub whole: u8,
    /// By column: what was granted to the role itself, and what it has from `PUBLIC` or another role of the kinds that
    /// it does not have on the whole.
    pub columns: BTreeMap<String, u8>,
}

impl Rights {
    fn on_columns(&self) -> u8 {
        self.columns.values().fold(0, |all, bits| all | bits)
    }

    fn any(&self) -> u8 {
        self.whole | self.on_columns()
    }

    /// Whether `kind` is allowed on the column; without one, on any.
    fn may(&self, kind: u8, column: Option<&str>) -> bool {
        let on_columns = match column {
            Some(name) => self.columns.get(name).copied().unwrap_or(0),
            None => self.on_columns(),
        };
        (self.whole | on_columns) & kind != 0
    }

    /// The first thing that these allow and `other` does not.
    fn beyond(&self, other: &Self) -> Option<(u8, Option<&str>)> {
        let whole = self.whole & !other.whole;
        if whole != 0 {
            return Some((whole, None));
        }
        self.columns.iter().find_map(|(name, bits)| {
            let more = bits & !other.whole & !other.columns.get(name).copied().unwrap_or(0);
            (more != 0).then_some((more, Some(name.as_str())))
        })
    }

    /// Of which kinds these allow something that `other` does not.
    fn kinds_beyond(&self, other: &Self) -> u8 {
        self.columns.iter().fold(self.whole & !other.whole, |all, (name, bits)| {
            all | (bits & !other.whole & !other.columns.get(name).copied().unwrap_or(0))
        })
    }

    /// `SELECT ("id", "name"), INSERT`: as a `GRANT` says it.
    fn said(&self) -> String {
        let mut said = Vec::new();
        for (i, kind) in KINDS.iter().enumerate() {
            let bit = 1 << i;
            if self.whole & bit != 0 {
                said.push((*kind).to_owned());
                continue;
            }
            let columns: Vec<String> =
                self.columns.iter().filter(|(_, bits)| **bits & bit != 0).map(|(name, _)| ident(name)).collect();
            if !columns.is_empty() {
                said.push(format!("{kind} ({})", columns.join(", ")));
            }
        }
        said.join(", ")
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Namespace {
    pub name: String,
    /// Written by the transaction that asks, as below.
    pub new: bool,
    pub usage: [bool; 4],
    pub create: [bool; 4],
}

#[derive(Clone, Debug, Deserialize)]
pub struct Relation {
    pub oid: u32,
    pub schema: String,
    pub name: String,
    /// `r`, `p` (partitioned), `v`, `m` (materialized) or `f` (foreign).
    pub kind: String,
    pub partition: bool,
    pub rls: bool,
    /// `security_invoker`.
    pub invoker: bool,
    pub new: bool,
    pub held: [Rights; 4],
}

impl Relation {
    fn label(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    fn kind(&self) -> String {
        let kind = match self.kind.as_str() {
            "v" => "view",
            "m" => "materialized_view",
            _ => "table",
        };
        kind.to_owned()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Routine {
    pub oid: u32,
    pub schema: String,
    pub name: String,
    /// The types of its arguments; one of an extension without its schema, which may be another one here.
    pub signature: String,
    /// As a statement names it.
    pub written: String,
    /// What a request can call: a function, and not one of a trigger.
    pub callable: bool,
    /// `SECURITY DEFINER`, and whether its `search_path` is fixed.
    pub definer: bool,
    pub path: bool,
    pub new: bool,
    pub execute: [bool; 4],
}

impl Routine {
    fn label(&self) -> String {
        format!("{}.{}({})", self.schema, self.name, self.signature)
    }

    /// The Data API never lets one be switched on that runs as its owner with the names of its caller.
    fn may_be_on(&self) -> bool {
        self.path || !self.definer
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Counter {
    pub schema: String,
    pub name: String,
    /// The table whose column owns it.
    pub table: Option<u32>,
    pub new: bool,
    /// `USAGE`, `SELECT`, `UPDATE` as bits.
    pub held: [u8; 4],
}

/// What the four hold on everything in some schemas.
#[derive(Clone, Debug, Default)]
pub struct Access {
    pub schemas: Vec<Namespace>,
    pub relations: Vec<Relation>,
    pub routines: Vec<Routine>,
    pub sequences: Vec<Counter>,
}

impl Access {
    /// Without what a role holds in an exposed schema that it may not use: none of its requests got there.
    fn reached(&self, api: &Api) -> Self {
        let mut reached = self.clone();
        for schema in self.schemas.iter().filter(|s| api.exposes(&s.name)) {
            for role in NAMED.into_iter().filter(|r| !schema.usage[*r]) {
                for r in reached.relations.iter_mut().filter(|r| r.schema == schema.name) {
                    r.held[role] = Rights::default();
                }
                for f in reached.routines.iter_mut().filter(|f| f.schema == schema.name) {
                    f.execute[role] = false;
                }
                for s in reached.sequences.iter_mut().filter(|s| s.schema == schema.name) {
                    s.held[role] = 0;
                }
            }
        }
        reached
    }

    fn relation(&self) -> HashMap<(&str, &str), &Relation> {
        self.relations.iter().map(|r| ((r.schema.as_str(), r.name.as_str()), r)).collect()
    }

    fn routine(&self) -> HashMap<(&str, &str, &str), &Routine> {
        self.routines.iter().map(|f| ((f.schema.as_str(), f.name.as_str(), f.signature.as_str()), f)).collect()
    }
}

/// What a table or view of the target uses without its caller naming it: in a policy, a default, a generated column, a
/// check, an index or the condition of a trigger, or as the body of a view.
#[derive(Clone, Debug, Deserialize)]
struct Use {
    /// The requests that need it, in bits of [`KINDS`].
    kinds: u8,
    /// Whom it concerns; a policy names roles.
    roles: [bool; 4],
    routine: Option<u32>,
    relation: Option<u32>,
    column: Option<String>,
}

impl Use {
    fn concerns(&self, role: usize, kinds: u8) -> bool {
        self.kinds & kinds != 0 && (self.roles[role] || self.roles[PUBLIC])
    }
}

#[derive(Debug, Deserialize)]
struct UsesRow {
    relation: u32,
    uses: Vec<Use>,
}

type Uses = HashMap<u32, Vec<Use>>;

// ------------------------------------------------------------------ the questions

/// `oid` 0 is `PUBLIC`, NULL a role that is not there; it holds nothing.
const WHO: &str = "WITH who AS ( \
         SELECT v.i, CASE WHEN v.name = 'public' THEN 0::oid \
                          ELSE (SELECT r.oid FROM pg_roles r WHERE r.rolname = v.name) END AS oid \
         FROM (VALUES (0, 'anon'), (1, 'authenticated'), (2, 'service_role'), (3, 'public')) v(i, name)), \
     kinds(name, bit) AS (VALUES ('SELECT', 1), ('INSERT', 2), ('UPDATE', 4), ('DELETE', 8))";

/// The questions for [`Access`], about the schemas for which the condition on `n` (a `pg_namespace` row) holds.
pub struct Questions {
    pub schemas: String,
    pub relations: String,
    pub routines: String,
    pub sequences: String,
}

impl Questions {
    pub fn about(schemas: &str) -> Self {
        Self {
            schemas: format!(
                "{WHO} SELECT jsonb_build_object('name', n.nspname, 'new', age(n.xmin) <= 0, \
                   'usage', (SELECT jsonb_agg(coalesce(has_schema_privilege(w.oid, n.oid, 'USAGE'), false) ORDER BY w.i) \
                             FROM who w), \
                   'create', (SELECT jsonb_agg(coalesce(has_schema_privilege(w.oid, n.oid, 'CREATE'), false) \
                                               ORDER BY w.i) FROM who w)) \
                 FROM pg_namespace n WHERE {schemas} ORDER BY n.nspname"
            ),
            relations: format!(
                "{WHO} SELECT jsonb_build_object('oid', c.oid::bigint, 'schema', n.nspname, 'name', c.relname, \
                   'kind', c.relkind::text, 'partition', c.relispartition, 'rls', c.relrowsecurity, \
                   'invoker', EXISTS (SELECT 1 FROM pg_options_to_table(c.reloptions) o \
                                      WHERE CASE WHEN o.option_name = 'security_invoker' THEN o.option_value::bool END), \
                   'new', age(c.xmin) <= 0, \
                   'held', (SELECT jsonb_agg(jsonb_build_object( \
                       'whole', (SELECT coalesce(sum(k.bit), 0) FROM kinds k \
                                 WHERE has_table_privilege(w.oid, c.oid, k.name)), \
                       'columns', (SELECT coalesce(jsonb_object_agg(x.name, x.bits), '{{}}'::jsonb) FROM ( \
                           SELECT a.attname AS name, \
                                  (SELECT sum(k.bit) FROM (VALUES ('SELECT', 1), ('INSERT', 2), ('UPDATE', 4)) k(name, bit) \
                                   WHERE EXISTS (SELECT 1 FROM aclexplode(a.attacl) g \
                                                 WHERE g.grantee = w.oid AND g.privilege_type = k.name) \
                                      OR (has_column_privilege(w.oid, c.oid, a.attnum, k.name) \
                                          AND NOT has_table_privilege(w.oid, c.oid, k.name))) AS bits \
                           FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
                                                 AND a.attacl IS NOT NULL) x \
                         WHERE x.bits IS NOT NULL)) ORDER BY w.i) FROM who w)) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE {schemas} AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {} ORDER BY c.oid",
                not_extension_member("pg_class", "c.oid")
            ),
            routines: format!(
                "{WHO}, extended(oid, name) AS MATERIALIZED ( \
                     SELECT x.oid, x.name FROM pg_type t \
                       JOIN pg_depend d ON d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e' \
                       CROSS JOIN LATERAL (VALUES (t.oid, quote_ident(t.typname)), \
                                                  (t.typarray, quote_ident(t.typname) || '[]')) x(oid, name)) \
                 SELECT jsonb_build_object('oid', p.oid::bigint, 'schema', n.nspname, 'name', p.proname, \
                   'signature', coalesce((SELECT string_agg(coalesce((SELECT e.name FROM extended e WHERE e.oid = t.type), \
                                                                     format_type(t.type, NULL)), ', ' ORDER BY t.i) \
                                          FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY t(type, i)), ''), \
                   'written', p.oid::regprocedure::text, \
                   'callable', p.prokind = 'f' AND p.prorettype <> 'trigger'::regtype \
                               AND p.prorettype <> 'event_trigger'::regtype, \
                   'definer', p.prosecdef, \
                   'path', EXISTS (SELECT 1 FROM unnest(p.proconfig) s WHERE s LIKE 'search\\_path=%'), \
                   'new', age(p.xmin) <= 0, \
                   'execute', (SELECT jsonb_agg(coalesce(has_function_privilege(w.oid, p.oid, 'EXECUTE'), false) \
                                                ORDER BY w.i) FROM who w)) \
                 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
                 WHERE {schemas} AND {} ORDER BY p.oid",
                not_extension_member("pg_proc", "p.oid")
            ),
            sequences: format!(
                "{WHO} SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, \
                   'table', (SELECT d.refobjid::bigint FROM pg_depend d \
                             WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid \
                               AND d.refclassid = 'pg_class'::regclass AND d.refobjsubid <> 0 \
                               AND d.deptype IN ('a', 'i') LIMIT 1), \
                   'new', age(c.xmin) <= 0, \
                   'held', (SELECT jsonb_agg((SELECT coalesce(sum(k.bit), 0) \
                                              FROM (VALUES ('USAGE', 1), ('SELECT', 2), ('UPDATE', 4)) k(name, bit) \
                                              WHERE has_sequence_privilege(w.oid, c.oid, k.name)) ORDER BY w.i) \
                            FROM who w)) \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE {schemas} AND c.relkind = 'S' AND {} ORDER BY c.oid",
                not_extension_member("pg_class", "c.oid")
            ),
        }
    }
}

/// [`UsesRow`] for the tables and views of these schemas, from what Postgres itself knows (`pg_depend`): not what a
/// function names in its text, and nothing that is built in. A table's own columns are no use of another object.
fn uses_question(schemas: &str) -> String {
    format!(
        "{WHO}, mine AS (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                         WHERE {schemas} AND c.relkind IN ('r', 'p', 'v')), \
         parts(class, part, relation, kinds, roles, itself) AS ( \
             SELECT 'pg_policy'::regclass, p.oid, p.polrelid, \
                    CASE p.polcmd WHEN 'r' THEN 1 WHEN 'a' THEN 2 WHEN 'w' THEN 4 WHEN 'd' THEN 8 ELSE 15 END, \
                    p.polroles, 0::oid FROM pg_policy p JOIN mine m ON m.oid = p.polrelid \
             UNION ALL \
             SELECT 'pg_attrdef'::regclass, d.oid, d.adrelid, CASE WHEN a.attgenerated = '' THEN 2 ELSE 6 END, \
                    '{{0}}'::oid[], 0::oid \
               FROM pg_attrdef d JOIN mine m ON m.oid = d.adrelid \
               JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum \
             UNION ALL \
             SELECT 'pg_constraint'::regclass, c.oid, c.conrelid, 6, '{{0}}'::oid[], 0::oid \
               FROM pg_constraint c JOIN mine m ON m.oid = c.conrelid WHERE c.contype = 'c' \
             UNION ALL \
             SELECT 'pg_class'::regclass, i.indexrelid, i.indrelid, 6, '{{0}}'::oid[], 0::oid \
               FROM pg_index i JOIN mine m ON m.oid = i.indrelid \
             UNION ALL \
             SELECT 'pg_trigger'::regclass, t.oid, t.tgrelid, \
                    (t.tgtype & 4) / 2 + (t.tgtype & 8) + (t.tgtype & 16) / 4, '{{0}}'::oid[], t.tgfoid \
               FROM pg_trigger t JOIN mine m ON m.oid = t.tgrelid WHERE NOT t.tgisinternal AND t.tgqual IS NOT NULL \
             UNION ALL \
             SELECT 'pg_rewrite'::regclass, r.oid, r.ev_class, 15, '{{0}}'::oid[], 0::oid \
               FROM pg_rewrite r JOIN mine m ON m.oid = r.ev_class) \
         SELECT jsonb_build_object('relation', x.relation::bigint, 'uses', jsonb_agg(x.used)) FROM ( \
             SELECT DISTINCT s.relation, jsonb_build_object('kinds', s.kinds, \
                 'roles', (SELECT jsonb_agg(coalesce(w.oid = ANY (s.roles), false) ORDER BY w.i) FROM who w), \
                 'routine', CASE WHEN d.refclassid = 'pg_proc'::regclass THEN d.refobjid::bigint END, \
                 'relation', CASE WHEN d.refclassid = 'pg_class'::regclass THEN d.refobjid::bigint END, \
                 'column', a.attname) AS used \
               FROM parts s JOIN pg_depend d ON d.classid = s.class AND d.objid = s.part \
               LEFT JOIN pg_attribute a ON d.refclassid = 'pg_class'::regclass AND d.refobjsubid <> 0 \
                                       AND a.attrelid = d.refobjid AND a.attnum = d.refobjsubid \
              WHERE (d.refclassid = 'pg_proc'::regclass AND d.refobjid <> s.itself) \
                 OR (d.refclassid = 'pg_class'::regclass AND d.refobjid <> s.relation)) x \
          GROUP BY x.relation"
    )
}

fn unread(err: PgError) -> JobError {
    tracing::warn!(error = %err, "import: the target's catalogue was not read");
    JobError::new("restore_failed", "The target's catalog could not be read, so nothing was kept.")
}

/// One answer of the target, inside the restore's transaction.
pub(super) async fn ask<T: Stream, R: DeserializeOwned>(
    dst: &mut PgConn<T>,
    question: &str,
) -> Result<Vec<R>, JobError> {
    let asked = [
        "SAVEPOINT oxa_look",
        // So each name is written with its schema, and nothing of the project stands in front of what is built in.
        "SET LOCAL search_path TO pg_catalog, extensions",
        question,
        "ROLLBACK TO SAVEPOINT oxa_look",
        "RELEASE SAVEPOINT oxa_look",
    ];
    let found = dst.run(&asked, 2, ANSWER_ROWS, ANSWER_MAX).await.map_err(unread)?;
    if found.truncated {
        return Err(JobError::new("restore_failed", "The target's catalog is larger than an import handles."));
    }
    let texts = found.rows.into_iter().filter_map(|row| row.into_iter().next().flatten());
    texts.map(|text| serde_json::from_str(&text).map_err(JobError::internal)).collect()
}

/// Whether the agent has set the Data API up in this database: its three roles and both event triggers, which are the
/// last things that its transaction makes.
pub async fn installed<T: Stream>(dst: &mut PgConn<T>) -> Result<bool, JobError> {
    let sql = "SELECT 1 WHERE 3 = (SELECT count(*) FROM pg_catalog.pg_roles \
                                   WHERE rolname IN ('anon', 'authenticated', 'service_role')) \
                 AND 2 = (SELECT count(*) FROM pg_catalog.pg_event_trigger \
                          WHERE evtname IN ('oxarium_data_api_ddl', 'oxarium_data_api_drop') AND evtenabled <> 'D')";
    dst.run(&[sql], 0, 1, 1024).await.map(|found| !found.rows.is_empty()).map_err(unread)
}

// ------------------------------------------------------------------ what is given

/// What the three get where the four `held` something. Where a role had the whole and columns of it as well, only the
/// columns: the platform takes the rest back ("Narrower wins", docs/data-api.md section 2). It also takes from `anon`
/// what `authenticated` has on columns only, so `anon` gets those columns.
fn given(held: &[Rights; 4]) -> [Rights; 3] {
    let mut given = NAMED.map(|role| held[role].clone());
    for rights in &mut given {
        rights.whole &= !rights.on_columns();
    }
    let narrower = given[SIGNED_IN].on_columns() & given[ANON].whole;
    if narrower != 0 {
        given[ANON].whole &= !narrower;
        for (name, bits) in given[SIGNED_IN].columns.clone() {
            if bits & narrower != 0 {
                *given[ANON].columns.entry(name).or_default() |= bits & narrower;
            }
        }
    }
    given
}

/// The statements that give visitors on the whole again what they had there. None where the platform would take it back:
/// `authenticated` has only columns of what `anon` had whole.
fn wide_again(table: &str, held: &[Rights; 4]) -> Option<String> {
    let only_columns = held[SIGNED_IN].on_columns() & !held[SIGNED_IN].whole;
    if held[ANON].whole & only_columns != 0 {
        return None;
    }
    let mut sql = format!("REVOKE ALL ON TABLE {table} FROM anon, authenticated");
    for role in VISITORS.into_iter().filter(|r| held[*r].any() != 0) {
        sql.push_str(&format!("; GRANT {} ON TABLE {table} TO {}", held[role].said(), ROLES[role]));
    }
    Some(sql)
}

/// `anon, service_role` for bits of [`NAMED`].
fn role_names(roles: u8) -> String {
    let names: Vec<&str> = NAMED.into_iter().filter(|r| roles & (1 << r) != 0).map(|r| ROLES[r]).collect();
    names.join(", ")
}

/// `select`, `insert`: as the report says them.
fn kind_names(bits: u8) -> Vec<String> {
    KINDS.iter().enumerate().filter(|(i, _)| bits & (1 << i) != 0).map(|(_, kind)| kind.to_lowercase()).collect()
}

/// The roles for which `holds` is true, as bits.
fn bits_of(roles: impl IntoIterator<Item = usize>, holds: impl Fn(usize) -> bool) -> u8 {
    roles.into_iter().filter(|role| holds(*role)).fold(0, |all, role| all | (1 << role))
}

/// The policy for whoever it speaks of here. `None`: for a command that does not exist.
fn create_policy(p: &PolicyRow) -> Option<String> {
    let command = ["ALL", "SELECT", "INSERT", "UPDATE", "DELETE"].into_iter().find(|c| *c == p.command)?;
    let to = if p.everybody { "PUBLIC".to_owned() } else { role_names(named_in(p)) };
    let kind = if p.permissive { "PERMISSIVE" } else { "RESTRICTIVE" };
    let mut sql = format!(
        "CREATE POLICY {} ON {} AS {kind} FOR {command} TO {to}",
        ident(&p.name),
        qualified(&p.schema, &p.table)
    );
    if let Some(using) = &p.using {
        sql.push_str(&format!(" USING ({using})"));
    }
    if let Some(check) = &p.with_check {
        sql.push_str(&format!(" WITH CHECK ({check})"));
    }
    Some(sql)
}

/// The roles by name that had the rights of one that the policy names, as bits.
fn named_in(p: &PolicyRow) -> u8 {
    bits_of(NAMED, |role| p.here.iter().any(|name| name == ROLES[role]))
}

/// The functions that a visitor's request calls without naming them: by oid, the visitors as bits.
fn called(target: &Access, uses: &Uses) -> HashMap<u32, u8> {
    let mut called = HashMap::new();
    for r in &target.relations {
        for role in VISITORS {
            let kinds = r.held[role].any();
            for used in uses.get(&r.oid).into_iter().flatten().filter(|u| u.concerns(role, kinds)) {
                if let Some(routine) = used.routine {
                    *called.entry(routine).or_default() |= 1u8 << role;
                }
            }
        }
    }
    called
}

/// The table whose policies say who may be in a private channel, as the agent makes it with the Data API
/// (docs/data-api.md section 10), and not one of the project's under this name. It is in none of the restored schemas.
const CHANNELS: &str = "n.nspname = 'realtime' AND c.relname = 'messages' \
                        AND (SELECT o.rolsuper FROM pg_roles o WHERE o.oid = n.nspowner)";

/// The source's or the platform's own, which the source's policies are for.
fn is_channels(schema: &str, table: &str) -> bool {
    (schema, table) == ("realtime", "messages")
}

/// Whether policies of private channels come along, which want the platform's table.
pub fn speaks_of_channels(cat: &Catalog) -> bool {
    cat.policies.iter().any(|p| is_channels(&p.schema, &p.table))
}

/// Whether that table is there. The agent makes it a moment after the rest of the Data API ([`installed`]).
pub async fn has_channels<T: Stream>(dst: &mut PgConn<T>) -> Result<bool, JobError> {
    let sql = format!(
        "SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE {CHANNELS}"
    );
    dst.run(&[&sql], 0, 1, 1024).await.map(|found| !found.rows.is_empty()).map_err(unread)
}

/// An object as a statement and as the report names it.
struct Named {
    written: String,
    label: String,
}

impl<S: Stream, T: Stream> Restorer<'_, S, T> {
    fn restored(&self) -> String {
        let names: Vec<String> = self.report.schemas.iter().map(|s| literal(s)).collect();
        format!("n.nspname = ANY (ARRAY[{}]::text[])", names.join(", "))
    }

    /// The tables in them, and the platform's of the channels: what its policies call is open to visitors, too.
    fn restored_tables(&self) -> String {
        format!("({} OR ({CHANNELS}))", self.restored())
    }

    async fn look(&mut self) -> Result<Access, JobError> {
        let ask_for = Questions::about(&self.restored());
        let tables = Questions::about(&self.restored_tables()).relations;
        Ok(Access {
            schemas: ask(self.dst, &ask_for.schemas).await?,
            relations: ask(self.dst, &tables).await?,
            routines: ask(self.dst, &ask_for.routines).await?,
            sequences: ask(self.dst, &ask_for.sequences).await?,
        })
    }

    /// The rules for visitors, after everything else and before the commit: policies, row level security, and what the
    /// three roles may do. The target has the Data API ([`installed`]) and its triggers give nothing by themselves in
    /// this session ([`super::restore::begin`]); what stands open without a rule they take back.
    pub async fn rules(&mut self, cat: &Catalog, api: &Api) -> Result<(), JobError> {
        let source = cat.access.reached(api);
        let made = self.look().await?;
        self.take_all(&source, &made, api).await?;
        let shut = self.policies(cat, &made).await?;
        for t in cat.tables.iter().filter(|t| t.rls) {
            if self.table_exists(&t.schema, &t.name) {
                let name = qualified(&t.schema, &t.name);
                self.must(&format!("ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")).await?;
            }
        }
        self.give(&source, &made, &shut, api).await?;
        let found: Vec<UsesRow> = ask(self.dst, &uses_question(&self.restored_tables())).await?;
        let uses: Uses = found.into_iter().map(|row| (row.relation, row.uses)).collect();
        let open = self.look().await?;
        self.switch_on(&source, &open, &uses, api).await?;

        let target = self.look().await?;
        if let Some(more) = wider(&source, &target, api) {
            return Err(JobError::new(
                "restore_failed",
                &format!("Here {more}, which the source does not allow. Nothing of the restore was kept."),
            ));
        }
        let here = Here { access: &target, uses: &uses, shut: &shut };
        describe(&mut self.report.rls, &mut self.report.truncated, &source, Some(&here), api);
        self.report.rls.carried = true;
        Ok(())
    }

    /// A statement without which the rules would be incomplete: the restore ends when it fails.
    async fn must(&mut self, sql: &str) -> Result<(), JobError> {
        self.exec(sql).await?.map_err(|message| {
            JobError::new("restore_failed", &format!("The rules for visitors could not be set: {message}"))
        })
    }

    /// Takes everything from the three roles and `PUBLIC`, by name and before anything is given: so the platform gives no
    /// defaults for these tables either, now or later (docs/data-api.md section 2). Outside the exposed schemas `PUBLIC`
    /// keeps a function that it could call at the source.
    async fn take_all(&mut self, source: &Access, made: &Access, api: &Api) -> Result<(), JobError> {
        let tables: Vec<String> =
            made.relations.iter().filter(|r| r.new && r.kind != "f").map(|r| qualified(&r.schema, &r.name)).collect();
        for part in tables.chunks(BATCH) {
            let list = part.join(", ");
            self.must(&format!("REVOKE ALL ON TABLE {list} FROM anon, authenticated, service_role, PUBLIC")).await?;
        }
        let there = source.routine();
        let routines: Vec<&str> = made
            .routines
            .iter()
            .filter(|f| f.new && f.execute[PUBLIC])
            .filter(|f| {
                let was = there.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str()));
                api.exposes(&f.schema) || !was.is_some_and(|f| f.execute[PUBLIC])
            })
            .map(|f| f.written.as_str())
            .collect();
        for part in routines.chunks(BATCH) {
            self.must(&format!("REVOKE EXECUTE ON ROUTINE {} FROM PUBLIC", part.join(", "))).await?;
        }
        Ok(())
    }

    /// The policies, as they are at the source, also those of the private channels. Answers the tables that stay closed
    /// to visitors, because one that speaks of them is missing: without a restrictive one they would see more.
    async fn policies(&mut self, cat: &Catalog, made: &Access) -> Result<HashSet<(String, String)>, JobError> {
        let channels = made.relations.iter().any(|r| !r.new && is_channels(&r.schema, &r.name));
        let mut shut = HashSet::new();
        for (i, p) in cat.policies.iter().enumerate() {
            let roles = named_in(p);
            let visitors = p.everybody || VISITORS.iter().any(|r| roles & (1 << r) != 0);
            let of_channels = is_channels(&p.schema, &p.table);
            let made = if !p.everybody && roles == 0 {
                Ok("not_needed")
            } else if !(self.table_exists(&p.schema, &p.table) || (channels && of_channels)) {
                Err("its table is not here".to_owned())
            } else if let Some(sql) = create_policy(p) {
                // That table was there before: one of an earlier import may stand on it.
                let before = format!("DROP POLICY IF EXISTS {} ON {}", ident(&p.name), qualified(&p.schema, &p.table));
                let steps = [before.as_str(), sql.as_str()];
                let made = self.exec_all(if of_channels { &steps } else { &steps[1..] }).await?;
                self.channels |= of_channels && made.is_ok();
                made.map(|()| "created")
            } else {
                Err("it is for an unknown command".to_owned())
            };
            // It does not wait for the rights of its table, which visitors have already.
            let made = match made {
                Err(message) if channels && of_channels && visitors && !p.permissive => {
                    self.must("REVOKE ALL ON realtime.messages FROM anon, authenticated").await?;
                    Err(format!(
                        "{message}. Private channels are closed until it is there; then GRANT SELECT, INSERT, UPDATE ON \
                         realtime.messages TO anon, authenticated"
                    ))
                }
                made => made,
            };
            let counts = &mut self.report.rls.policy_counts;
            let (status, error) = match made {
                Ok(status) if status == "created" => {
                    counts.created += 1;
                    (status, None)
                }
                Ok(status) => {
                    counts.not_needed += 1;
                    (status, None)
                }
                Err(message) => {
                    counts.failed += 1;
                    if visitors {
                        shut.insert((p.schema.clone(), p.table.clone()));
                    }
                    self.report.fail("policy", format!("{}.{}.{}", p.schema, p.table, p.name), &message);
                    ("failed", Some(clip(&message)))
                }
            };
            // `restore::describe` listed them in this order, as many as fit.
            if let Some(listed) = self.report.rls.policies.get_mut(i) {
                listed.status = Some(status.to_owned());
                listed.error = error;
            }
        }
        Ok(shut)
    }

    /// What each of the three roles had, on what is here. On a table without row level security and a view without
    /// `security_invoker` the platform takes it back at once and keeps it for the day when that is set.
    async fn give(
        &mut self,
        source: &Access,
        made: &Access,
        shut: &HashSet<(String, String)>,
        api: &Api,
    ) -> Result<(), JobError> {
        let here: HashSet<(&str, &str)> =
            made.relations.iter().filter(|r| r.new).map(|r| (r.schema.as_str(), r.name.as_str())).collect();
        let mut groups: BTreeMap<(String, u8), Vec<Named>> = BTreeMap::new();
        for r in source.relations.iter().filter(|r| matches!(r.kind.as_str(), "r" | "v")) {
            if !here.contains(&(r.schema.as_str(), r.name.as_str())) {
                continue;
            }
            let closed = shut.contains(&(r.schema.clone(), r.name.clone()));
            let mut said: BTreeMap<String, u8> = BTreeMap::new();
            for (role, rights) in given(&r.held).iter().enumerate() {
                if rights.any() != 0 && !(closed && VISITORS.contains(&role)) {
                    *said.entry(rights.said()).or_default() |= 1u8 << role;
                }
            }
            for (what, roles) in said {
                let object = Named { written: qualified(&r.schema, &r.name), label: r.label() };
                groups.entry((what, roles)).or_default().push(object);
            }
        }
        for ((what, roles), tables) in &groups {
            self.grant(&format!("{what} ON TABLE"), tables, *roles).await?;
        }

        for schema in source.schemas.iter().filter(|s| !api.exposes(&s.name)) {
            let roles = bits_of(NAMED, |role| schema.usage[role]);
            if roles != 0 && self.report.schemas.contains(&schema.name) {
                let object = Named { written: ident(&schema.name), label: schema.name.clone() };
                self.grant("USAGE ON SCHEMA", &[object], roles).await?;
            }
        }

        // A sequence that a column owns follows its table by itself.
        let loose: HashSet<(&str, &str)> = made
            .sequences
            .iter()
            .filter(|s| s.new && s.table.is_none())
            .map(|s| (s.schema.as_str(), s.name.as_str()))
            .collect();
        let mut groups: BTreeMap<u8, Vec<Named>> = BTreeMap::new();
        for s in source.sequences.iter().filter(|s| loose.contains(&(s.schema.as_str(), s.name.as_str()))) {
            let roles = bits_of(NAMED, |role| s.held[role] & USAGE != 0);
            if roles != 0 {
                let object =
                    Named { written: qualified(&s.schema, &s.name), label: format!("{}.{}", s.schema, s.name) };
                groups.entry(roles).or_default().push(object);
            }
        }
        for (roles, sequences) in &groups {
            self.grant("USAGE ON SEQUENCE", sequences, *roles).await?;
        }
        Ok(())
    }

    /// The functions. In an exposed schema `EXECUTE` is what switches one on for `rpc`: visitors get those that a table or
    /// view which is open to them calls, the app's own server all that it had. Elsewhere whoever could call one can.
    async fn switch_on(&mut self, source: &Access, open: &Access, uses: &Uses, api: &Api) -> Result<(), JobError> {
        let there = source.routine();
        let called = called(open, uses);
        let mut groups: BTreeMap<u8, Vec<Named>> = BTreeMap::new();
        for f in open.routines.iter().filter(|f| f.new) {
            let Some(was) = there.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str())) else { continue };
            let wanted = if !api.exposes(&f.schema) {
                [true; 3]
            } else if f.may_be_on() {
                let called = called.get(&f.oid).copied().unwrap_or(0);
                [called & 1 != 0, called & 2 != 0, f.callable]
            } else {
                continue;
            };
            let roles = bits_of(NAMED, |role| wanted[role] && was.execute[role] && !f.execute[role]);
            if roles != 0 {
                groups.entry(roles).or_default().push(Named { written: f.written.clone(), label: f.label() });
            }
        }
        for (roles, routines) in &groups {
            self.grant("EXECUTE ON ROUTINE", routines, *roles).await?;
        }
        Ok(())
    }

    /// One `GRANT` for many objects. When it is refused, one for each, and those that are refused then stand in the report.
    async fn grant(&mut self, what: &str, objects: &[Named], roles: u8) -> Result<(), JobError> {
        let to = role_names(roles);
        for part in objects.chunks(BATCH) {
            let list: Vec<&str> = part.iter().map(|o| o.written.as_str()).collect();
            if self.exec(&format!("GRANT {what} {} TO {to}", list.join(", "))).await?.is_ok() {
                continue;
            }
            for object in part {
                if let Err(message) = self.exec(&format!("GRANT {what} {} TO {to}", object.written)).await? {
                    self.report.fail("grant", object.label.clone(), &message);
                }
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ what came of it

/// The first right that a visitor, or everybody, has on something that the restore made and did not have at the source,
/// or the first table without the row level security that it had there. The platform gives two rights by itself: a
/// sequence that a column owns to whoever may insert there, and the use of an exposed schema.
fn wider(source: &Access, target: &Access, api: &Api) -> Option<String> {
    const WATCHED: [usize; 3] = [ANON, SIGNED_IN, PUBLIC];
    let nothing: [Rights; 4] = Default::default();
    let there = source.relation();
    for r in target.relations.iter().filter(|r| r.new) {
        let was = there.get(&(r.schema.as_str(), r.name.as_str()));
        if was.is_some_and(|was| was.rls) && !r.rls {
            return Some(format!("{} has no row level security", r.label()));
        }
        let was = was.map_or(&nothing, |r| &r.held);
        for role in WATCHED {
            if let Some((kinds, column)) = r.held[role].beyond(&was[role]) {
                let what = kind_names(kinds).join(" and ");
                let column = column.map(|c| format!(" (column {c})")).unwrap_or_default();
                return Some(format!("{} may {what} {}{column}", ROLES[role], r.label()));
            }
        }
    }
    let there = source.routine();
    for f in target.routines.iter().filter(|f| f.new) {
        let was = there.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str()));
        for role in WATCHED {
            if f.execute[role] && !was.is_some_and(|f| f.execute[role]) {
                return Some(format!("{} may call {}", ROLES[role], f.label()));
            }
        }
    }
    let there: HashMap<(&str, &str), &Counter> =
        source.sequences.iter().map(|s| ((s.schema.as_str(), s.name.as_str()), s)).collect();
    let tables: HashMap<u32, &Relation> = target.relations.iter().map(|r| (r.oid, r)).collect();
    for s in target.sequences.iter().filter(|s| s.new) {
        let was = there.get(&(s.schema.as_str(), s.name.as_str())).map_or([0; 4], |s| s.held);
        let table = s.table.and_then(|oid| tables.get(&oid));
        for role in WATCHED {
            let inserts = table.is_some_and(|t| t.held[role].may(INSERT, None));
            if s.held[role] & !was[role] & !(if inserts { USAGE } else { 0 }) != 0 {
                return Some(format!("{} may use the sequence {}.{}", ROLES[role], s.schema, s.name));
            }
        }
    }
    let there: HashMap<&str, &Namespace> = source.schemas.iter().map(|s| (s.name.as_str(), s)).collect();
    for s in target.schemas.iter().filter(|s| s.new) {
        let was = there.get(s.name.as_str());
        for role in WATCHED {
            let usage = api.exposes(&s.name) || was.is_some_and(|w| w.usage[role]);
            if (s.usage[role] && !usage) || (s.create[role] && !was.is_some_and(|w| w.create[role])) {
                return Some(format!("{} may use the schema {}", ROLES[role], s.name));
            }
        }
    }
    None
}

/// The target after the restore.
struct Here<'a> {
    access: &'a Access,
    uses: &'a Uses,
    /// Tables with a policy that speaks of visitors and is missing.
    shut: &'a HashSet<(String, String)>,
}

/// Everything by name, to follow what a request needs.
struct Compared<'a> {
    source: HashMap<(&'a str, &'a str), &'a Relation>,
    source_routines: HashMap<(&'a str, &'a str, &'a str), &'a Routine>,
    relations: HashMap<u32, &'a Relation>,
    routines: HashMap<u32, &'a Routine>,
    uses: &'a Uses,
}

impl Compared<'_> {
    /// What a request of `kinds` on the relation needs and may not use here, while the source allowed it. Whoever reads a
    /// table for a policy or a view needs in turn what its own policies use.
    fn missing(&self, role: usize, r: &Relation, kinds: u8, seen: &mut HashSet<u32>, missing: &mut BTreeSet<String>) {
        for used in self.uses.get(&r.oid).into_iter().flatten().filter(|u| u.concerns(role, kinds)) {
            if let Some(f) = used.routine.and_then(|oid| self.routines.get(&oid)) {
                let was = self.source_routines.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str()));
                if !f.execute[role] && was.is_some_and(|f| f.execute[role]) {
                    missing.insert(f.label());
                }
            }
            let Some(read) = used.relation.and_then(|oid| self.relations.get(&oid)) else { continue };
            let column = used.column.as_deref();
            if read.held[role].may(SELECT, column) {
                if seen.insert(read.oid) {
                    self.missing(role, read, SELECT, seen, missing);
                }
            } else if let Some(was) = self.source.get(&(read.schema.as_str(), read.name.as_str()))
                && was.held[role].may(SELECT, column)
            {
                missing.insert(read.label());
            }
        }
    }
}

/// Fills in what visitors reached at the source and what of it they reach here; with the Data API off (`here` is not
/// there) that is nothing.
pub fn describe_closed(rls: &mut RlsReport, truncated: &mut bool, source: &Access, api: &Api) {
    describe(rls, truncated, &source.reached(api), None, api);
}

fn describe(rls: &mut RlsReport, truncated: &mut bool, source: &Access, here: Option<&Here<'_>>, api: &Api) {
    let made = here.map(|h| h.access.relation()).unwrap_or_default();
    let mut closed: Vec<(usize, Closed)> = Vec::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for r in source.relations.iter().filter(|r| api.exposes(&r.schema)) {
        let reached = VISITORS.map(|role| r.held[role].any());
        if reached == [0, 0] {
            continue;
        }
        let shut = here.is_some_and(|h| h.shut.contains(&(r.schema.clone(), r.name.clone())));
        let there = here.map(|_| made.get(&(r.schema.as_str(), r.name.as_str())).copied());
        let Some((reason, open_with)) = why_closed(r, there, shut) else { continue };
        names.insert(r.label());
        closed.push((
            REASONS.iter().position(|x| *x == reason).unwrap_or(REASONS.len()),
            Closed {
                schema: r.schema.clone(),
                name: r.name.clone(),
                kind: r.kind(),
                reason: reason.to_owned(),
                anon: kind_names(reached[ANON]),
                authenticated: kind_names(reached[SIGNED_IN]),
                open_with,
            },
        ));
    }
    closed.sort_by(|a, b| (a.0, &a.1.schema, &a.1.name).cmp(&(b.0, &b.1.schema, &b.1.name)));

    let mut waiting: Vec<Waiting> = Vec::new();
    let mut used_by: HashMap<u32, BTreeSet<String>> = HashMap::new();
    if let Some(here) = here {
        let compared = Compared {
            source: source.relation(),
            source_routines: source.routine(),
            relations: here.access.relations.iter().map(|r| (r.oid, r)).collect(),
            routines: here.access.routines.iter().map(|f| (f.oid, f)).collect(),
            uses: here.uses,
        };
        for r in &here.access.relations {
            for routine in here.uses.get(&r.oid).into_iter().flatten().filter_map(|u| u.routine) {
                used_by.entry(routine).or_default().insert(r.label());
            }
            if !api.exposes(&r.schema) || !compared.source.contains_key(&(r.schema.as_str(), r.name.as_str())) {
                continue;
            }
            let mut needs = BTreeSet::new();
            for role in VISITORS {
                let kinds = r.held[role].any();
                compared.missing(role, r, kinds, &mut HashSet::from([r.oid]), &mut needs);
            }
            if !needs.is_empty() {
                names.insert(r.label());
                *truncated |= needs.len() > NAMES_MAX;
                let needs = needs.into_iter().take(NAMES_MAX).collect();
                waiting.push(Waiting { schema: r.schema.clone(), name: r.name.clone(), needs });
            }
        }
        waiting.sort_by(|a, b| (&a.schema, &a.name).cmp(&(&b.schema, &b.name)));
    }

    let made = here.map(|h| h.access.routine()).unwrap_or_default();
    let mut functions: Vec<VisitorFunction> = Vec::new();
    for f in source.routines.iter().filter(|f| api.exposes(&f.schema) && f.callable) {
        let could = bits_of(VISITORS, |role| f.execute[role]);
        if could == 0 {
            continue;
        }
        let there = made.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str()));
        let can = there.map_or(0, |f| bits_of(VISITORS, |role| f.execute[role]));
        let reason = if can != 0 {
            None
        } else if here.is_some() && there.is_none() {
            Some("not_restored")
        } else if !f.may_be_on() {
            Some("search_path_not_fixed")
        } else {
            Some("not_switched_on")
        };
        let missing = role_names(could & !can);
        let open_with = there
            .filter(|f| f.may_be_on() && !missing.is_empty())
            .map(|f| format!("GRANT EXECUTE ON FUNCTION {} TO {missing}", f.written));
        let users: Vec<String> = there.and_then(|f| used_by.remove(&f.oid)).into_iter().flatten().collect();
        *truncated |= users.len() > NAMES_MAX;
        functions.push(VisitorFunction {
            schema: f.schema.clone(),
            name: f.name.clone(),
            signature: f.signature.clone(),
            state: if can != 0 { "on" } else { "off" }.to_owned(),
            reason: reason.map(str::to_owned),
            security_definer: f.definer,
            used_by: users.into_iter().take(NAMES_MAX).collect(),
            open_with,
        });
    }
    functions.sort_by(|a, b| {
        (a.state == "on", &a.schema, &a.name, &a.signature).cmp(&(b.state == "on", &b.schema, &b.name, &b.signature))
    });

    let server = here.map(|h| closed_to_server(source, h.access, api)).unwrap_or_default();
    rls.lost = Lost {
        tables: names.len() as u64,
        functions: functions.iter().filter(|f| f.state == "off").count() as u64,
        server: server.len() as u64,
    };
    for (_, entry) in closed {
        push(&mut rls.closed, truncated, entry);
    }
    for entry in waiting {
        push(&mut rls.waiting, truncated, entry);
    }
    for entry in functions {
        push(&mut rls.functions, truncated, entry);
    }
    for entry in server {
        push(&mut rls.server, truncated, entry);
    }
    for schema in source.schemas.iter().filter(|s| !api.exposes(&s.name)) {
        let holds = |role: usize| {
            schema.usage[role]
                && (source.relations.iter().any(|r| r.schema == schema.name && r.held[role].any() != 0)
                    || source.routines.iter().any(|f| f.schema == schema.name && f.callable && f.execute[role]))
        };
        if VISITORS.into_iter().any(holds) {
            push(&mut rls.schemas_closed, truncated, schema.name.clone());
        }
    }
}

/// What came and is less open to the app's own server than it was. What did not come stands elsewhere in the report.
fn closed_to_server(source: &Access, target: &Access, api: &Api) -> Vec<ServerClosed> {
    let mut closed = Vec::new();
    let made = target.relation();
    for r in source.relations.iter().filter(|r| api.exposes(&r.schema)) {
        let Some(came) = made.get(&(r.schema.as_str(), r.name.as_str())) else { continue };
        let less = r.held[SERVICE].kinds_beyond(&came.held[SERVICE]);
        if less == 0 {
            continue;
        }
        let reason = if r.kind == "m" {
            "kind_not_supported"
        } else if given(&r.held)[SERVICE].beyond(&came.held[SERVICE]).is_none() {
            "narrower_wins"
        } else {
            "grant_failed"
        };
        let (name, privileges) = (r.label(), kind_names(less));
        closed.push(ServerClosed { name, kind: r.kind(), reason: reason.to_owned(), privileges });
    }
    let made = target.routine();
    for f in source.routines.iter().filter(|f| api.exposes(&f.schema) && f.callable && f.execute[SERVICE]) {
        let came = made.get(&(f.schema.as_str(), f.name.as_str(), f.signature.as_str()));
        if came.is_none_or(|came| came.execute[SERVICE]) {
            continue;
        }
        closed.push(ServerClosed {
            name: f.label(),
            kind: "function".to_owned(),
            reason: if f.may_be_on() { "grant_failed" } else { "search_path_not_fixed" }.to_owned(),
            privileges: vec!["execute".to_owned()],
        });
    }
    closed
}

/// Why something that visitors reached is closed here, in the order of the report.
const REASONS: [&str; 7] = [
    "rls_off",
    "policy_failed",
    "not_security_invoker",
    "kind_not_supported",
    "not_restored",
    "narrower_wins",
    "api_off",
];

/// Why visitors do not reach here all that they reached of `r` at the source, and the SQL that changes it. `there` is not
/// given when the Data API is off, and holds nothing when the target does not have it.
fn why_closed(r: &Relation, there: Option<Option<&Relation>>, shut: bool) -> Option<(&'static str, Option<String>)> {
    if matches!(r.kind.as_str(), "m" | "f") {
        return Some(("kind_not_supported", None));
    }
    let table = r.kind != "v";
    let Some(there) = there else {
        let reason = if r.partition || r.kind == "p" {
            "not_restored"
        } else if table && !r.rls {
            "rls_off"
        } else if !table && !r.invoker {
            "not_security_invoker"
        } else {
            "api_off"
        };
        return Some((reason, None));
    };
    let Some(there) = there else { return Some(("not_restored", None)) };
    let name = qualified(&r.schema, &r.name);
    if shut {
        return Some(("policy_failed", None));
    }
    if table && !there.rls {
        return Some(("rls_off", Some(format!("ALTER TABLE {name} ENABLE ROW LEVEL SECURITY"))));
    }
    if !table && !there.invoker {
        return Some(("not_security_invoker", Some(format!("ALTER VIEW {name} SET (security_invoker = true)"))));
    }
    if VISITORS.into_iter().all(|role| r.held[role].beyond(&there.held[role]).is_none()) {
        return None;
    }
    let given = given(&r.held);
    if VISITORS.into_iter().all(|role| given[role].beyond(&there.held[role]).is_none()) {
        return Some(("narrower_wins", wide_again(&name, &r.held)));
    }
    Some(("not_restored", None))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rights(whole: u8, columns: &[(&str, u8)]) -> Rights {
        Rights { whole, columns: columns.iter().map(|(name, bits)| ((*name).to_owned(), *bits)).collect() }
    }

    const ALL: u8 = 15;
    const REST: u8 = ALL & !SELECT;

    /// What is given is what the platform leaves: a column's grant takes the whole of its kind back.
    #[test]
    fn a_column_by_itself_narrows_the_whole() {
        let none = || rights(0, &[]);
        let held = [rights(ALL, &[]), rights(ALL, &[("id", SELECT)]), rights(ALL, &[]), none()];
        let given = given(&held);
        assert_eq!(
            given[ANON],
            rights(REST, &[("id", SELECT)]),
            "what a visitor may not see, one without an account may not"
        );
        assert_eq!(given[SIGNED_IN], rights(REST, &[("id", SELECT)]));
        assert_eq!(given[SERVICE], rights(ALL, &[]));
        assert_eq!(given[SIGNED_IN].said(), "SELECT (\"id\"), INSERT, UPDATE, DELETE");
        assert_eq!(rights(SELECT, &[("odd \"name", INSERT)]).said(), "SELECT, INSERT (\"odd \"\"name\")");
        for (role, was) in held.iter().take(3).enumerate() {
            assert_eq!(given[role].beyond(was), None, "never more than there was");
        }
        let again = wide_again("\"public\".\"t\"", &held).unwrap();
        assert!(
            again.ends_with("; GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE \"public\".\"t\" TO authenticated"),
            "{again}"
        );
        // Only columns for those who signed in: no statement gives `anon` the whole here.
        let held = [rights(ALL, &[]), rights(0, &[("id", SELECT)]), none(), none()];
        assert_eq!(wide_again("t", &held), None);
    }

    #[test]
    fn a_right_beyond_is_found_on_the_whole_and_on_a_column() {
        let was = rights(SELECT, &[("name", 4)]);
        assert_eq!(rights(SELECT, &[("name", 4)]).beyond(&was), None);
        assert_eq!(rights(0, &[("id", SELECT)]).beyond(&was), None, "the whole covers each column");
        assert_eq!(rights(SELECT | INSERT, &[]).beyond(&was), Some((INSERT, None)));
        assert_eq!(rights(4, &[]).beyond(&was), Some((4, None)), "a column does not cover the whole");
        assert_eq!(rights(0, &[("id", 4)]).beyond(&was), Some((4, Some("id"))));
        assert!(was.may(4, Some("name")) && !was.may(4, Some("id")) && was.may(4, None) && was.may(SELECT, Some("id")));
        assert_eq!(rights(SELECT | INSERT, &[("name", 4), ("id", 4)]).kinds_beyond(&was), INSERT | 4);
        assert_eq!(rights(0, &[("name", 4), ("id", SELECT)]).kinds_beyond(&was), 0);
    }

    #[test]
    fn a_table_without_its_row_level_security_ends_the_restore() {
        let side = |rls: bool, new: bool| {
            let none = json!({ "whole": 0, "columns": {} });
            let table = json!({ "oid": 1, "schema": "public", "name": "t", "kind": "r", "partition": false, "rls": rls,
                                "invoker": false, "new": new, "held": [none, none, none, none] });
            Access { relations: vec![serde_json::from_value(table).unwrap()], ..Access::default() }
        };
        let beyond = |there, here| wider(&side(there, false), &side(here, true), &Api::default());
        assert_eq!((beyond(true, true), beyond(false, false), beyond(false, true)), (None, None, None));
        assert_eq!(beyond(true, false).as_deref(), Some("public.t has no row level security"));
    }

    #[test]
    fn a_policy_names_nobody_but_visitors() {
        let mut p = PolicyRow {
            schema: "public".to_owned(),
            table: "t".to_owned(),
            name: "a \"b\"".to_owned(),
            permissive: false,
            roles: vec!["editors".to_owned()],
            everybody: false,
            here: vec!["authenticated".to_owned()],
            command: "UPDATE".to_owned(),
            using: Some("true".to_owned()),
            with_check: Some("(id > 0)".to_owned()),
        };
        let head = "CREATE POLICY \"a \"\"b\"\"\" ON \"public\".\"t\" AS RESTRICTIVE FOR UPDATE TO";
        assert_eq!(create_policy(&p).unwrap(), format!("{head} authenticated USING (true) WITH CHECK ((id > 0))"));
        p.everybody = true;
        assert_eq!(create_policy(&p).unwrap(), format!("{head} PUBLIC USING (true) WITH CHECK ((id > 0))"));
        p.command = "UPDATE TO anon USING (true); --".to_owned();
        assert_eq!(create_policy(&p), None);
    }

    #[test]
    fn the_same_data_api_whatever_the_order_of_its_schemas() {
        let api = |enabled, schemas: &[&str]| Api {
            enabled,
            schemas: schemas.iter().map(|s| (*s).to_owned()).collect(),
            ..Api::default()
        };
        let rls = RlsReport { carried: true, exposed: api(true, &["public", "api"]).schemas, ..RlsReport::default() };
        assert!(api(true, &["api", "public"]).is_that_of(&rls));
        assert!(!api(true, &["public"]).is_that_of(&rls) && !api(false, &["public", "api"]).is_that_of(&rls));
        let off = RlsReport { exposed: vec!["public".to_owned()], ..RlsReport::default() };
        assert!(api(false, &["api"]).is_that_of(&off), "nothing came, whatever it would expose");
        assert!(!api(true, &["public"]).is_that_of(&off));
    }
}
