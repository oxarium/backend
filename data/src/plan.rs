//! The plan of a read: one SQL statement and its parameters, from a parsed query and the schema
//! cache.
//!
//! **No byte of the request reaches the SQL text.** Names are looked up in the [`Schema`] and the
//! cached name is quoted; operators and casts come from fixed tables; every value, alias and JSON
//! key is a parameter, typed by oid; numbers are formatted here.
//!
//! The statement answers rows of three columns, and always at least one row:
//! - `total` (int8): with `count=exact`, the number of rows that match; null otherwise;
//! - `n` (int8): the rows on this page, the same in every row; null when the page is empty (then
//!   the one row only carries `total`);
//! - `j` (json): one row of the answer.
//!
//! The page is cut first (filters, order, limit), and the JSON of each row and its embeds is built
//! after it, row by row, so rows stream. Every embedded level has the row limit per parent, and a
//! to-many level keeps a running sum of the built JSON's size: past the cap a platform function
//! raises `54000`.

use std::fmt::Write as _;

use crate::parse::{Condition, Field, IsValue, Join, JsonKey, JsonStep, Op, Operand, OrderTerm, Query, SelectItem};
use crate::schema::{Column, RelationId, Schema, oid};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Anon,
    Authenticated,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    None,
    Exact,
}

/// Settings; these are the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanLimits {
    /// Rows per level and parent (PostgREST's `max-rows`, which applies to every level).
    pub max_rows: u64,
    /// The largest `offset` for `anon` and `authenticated`.
    pub max_offset: u64,
    /// Bytes of built JSON in one embedded array.
    pub embed_bytes: u64,
}

impl Default for PlanLimits {
    fn default() -> Self {
        Self { max_rows: 1000, max_offset: 100_000, embed_bytes: 2_621_440 }
    }
}

/// A read of one table or view.
#[derive(Clone, Copy, Debug)]
pub struct Read<'a> {
    pub schema: &'a str,
    pub relation: &'a str,
    pub query: &'a Query,
    pub count: Count,
    pub role: Role,
}

/// A parameter, sent as text and read by Postgres as `type_oid` (0: Postgres infers it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub value: String,
    pub type_oid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub sql: String,
    pub params: Vec<Param>,
}

/// A refusal, as PostgREST answers it. Like [`crate::parse::ParseError`], its message may repeat
/// names from the request: send it, never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<String>,
}

fn refuse(status: u16, code: &'static str, message: String) -> PlanError {
    PlanError { status, code, message, details: None }
}

/// The platform function an embedded array calls when it passes its cap.
pub const EMBED_TOO_LARGE: &str = "_platform.data_api_embed_too_large()";

/// Its definition, created with the Data API's roles (EXECUTE for `anon`, `authenticated` and
/// `service_role`; USAGE on `_platform` for them).
pub const EMBED_TOO_LARGE_SQL: &str = "CREATE OR REPLACE FUNCTION _platform.data_api_embed_too_large() \
RETURNS json LANGUAGE plpgsql VOLATILE SET search_path = '' AS $$ BEGIN \
RAISE EXCEPTION USING ERRCODE = '54000', MESSAGE = 'embedded result too large: select fewer rows or columns, or give the database more memory'; \
END $$;";

/// The arguments of one `json_build_object` (Postgres takes at most 100).
const PAIRS_PER_OBJECT: usize = 50;

pub fn plan_read(schema: &Schema, read: &Read<'_>, limits: &PlanLimits) -> Result<Plan, PlanError> {
    let Some(root) = schema.find(read.schema, read.relation) else {
        return Err(refuse(
            404,
            "PGRST205",
            format!("Could not find the table '{}.{}' in the schema cache", read.schema, read.relation),
        ));
    };
    let mut node = build(schema, root, &read.query.select)?;
    attach(&mut node, read.query)?;
    let mut w = Writer { schema, limits, role: read.role, params: Vec::new(), aliases: 0 };
    let sql = w.statement(&node, read.count)?;
    Ok(Plan { sql, params: w.params })
}

// The resolved request.

struct Node<'q> {
    rel: RelationId,
    items: Vec<Item<'q>>,
    conditions: Vec<&'q Condition>,
    order: Option<&'q [OrderTerm]>,
    limit: Option<u64>,
    offset: Option<u64>,
}

enum Item<'q> {
    Column {
        key: String,
        name: String,
        json: &'q [JsonStep],
        cast: Option<&'static str>,
    },
    /// `count` where the relation has no such column: the number of rows.
    Count {
        key: String,
    },
    Embed(Box<Embed<'q>>),
}

struct Embed<'q> {
    /// The alias, or the relation's name: the JSON key, and the name in a parameter's path.
    key: String,
    link: Link,
    inner: bool,
    spread: bool,
    node: Node<'q>,
}

enum Link {
    /// (parent column, child column) pairs; `many`: the child side has many rows per parent.
    Direct { pairs: Vec<(String, String)>, many: bool },
    /// Through a junction: (junction column, parent column) and (junction column, child column).
    Junction { junction: RelationId, parent: Vec<(String, String)>, child: Vec<(String, String)> },
}

impl Link {
    fn many(&self) -> bool {
        match self {
            Self::Direct { many, .. } => *many,
            Self::Junction { .. } => true,
        }
    }
}

fn no_column(table: &str, column: &str) -> PlanError {
    refuse(400, "42703", format!("column {table}.{column} does not exist"))
}

fn build<'q>(schema: &Schema, rel: RelationId, select: &'q [SelectItem]) -> Result<Node<'q>, PlanError> {
    let relation = schema.relation(rel);
    let mut items = Vec::new();
    for item in select {
        match item {
            SelectItem::Star => {
                for c in &relation.columns {
                    items.push(Item::Column { key: c.name.clone(), name: c.name.clone(), json: &[], cast: None });
                }
            }
            SelectItem::Column { field, alias, cast } => {
                if field.name == "count" && field.json.is_empty() && relation.column("count").is_none() {
                    items.push(Item::Count { key: alias.clone().unwrap_or_else(|| "count".to_owned()) });
                    continue;
                }
                let Some(column) = relation.column(&field.name) else {
                    return Err(no_column(&relation.name, &field.name));
                };
                let cast = cast.as_deref().map(cast_type).transpose()?;
                let key = alias.clone().unwrap_or_else(|| default_key(field));
                items.push(Item::Column { key, name: column.name.clone(), json: field.json.as_slice(), cast });
            }
            SelectItem::Embed { relation: target, alias, hint, join, spread, select } => {
                let (child, link) = relationship(schema, rel, target, hint.as_deref())?;
                if *spread && link.many() {
                    return Err(PlanError {
                        status: 400,
                        code: "PGRST119",
                        message: format!("A spread operation on '{target}' is not possible"),
                        details: Some(format!(
                            "'{}' and '{target}' do not form a many-to-one or one-to-one relationship",
                            relation.name
                        )),
                    });
                }
                let node = build(schema, child, select)?;
                let key = alias.clone().unwrap_or_else(|| target.clone());
                items.push(Item::Embed(Box::new(Embed {
                    key,
                    link,
                    inner: *join == Some(Join::Inner),
                    spread: *spread,
                    node,
                })));
            }
        }
    }
    if items.len() > 1 && items.iter().any(|i| matches!(i, Item::Count { .. })) {
        return Err(refuse(
            400,
            "42803",
            format!("count in the select of '{}' must stand alone: it is an aggregate", relation.name),
        ));
    }
    Ok(Node { rel, items, conditions: Vec::new(), order: None, limit: None, offset: None })
}

/// PostgREST's key: the alias, else the last JSON key, else the column.
fn default_key(field: &Field) -> String {
    field
        .json
        .iter()
        .rev()
        .find_map(|s| match &s.key {
            JsonKey::Name(k) => Some(k.clone()),
            JsonKey::Index(_) => None,
        })
        .unwrap_or_else(|| field.name.clone())
}

/// Casts in `select` use a fixed list of built-in types: a user-defined cast or type would run its
/// own function.
fn cast_type(name: &str) -> Result<&'static str, PlanError> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "text" => "pg_catalog.text",
        "varchar" | "character varying" => "pg_catalog.varchar",
        "int2" | "smallint" => "pg_catalog.int2",
        "int4" | "int" | "integer" => "pg_catalog.int4",
        "int8" | "bigint" => "pg_catalog.int8",
        "numeric" | "decimal" => "pg_catalog.numeric",
        "float4" | "real" => "pg_catalog.float4",
        "float8" | "double precision" => "pg_catalog.float8",
        "bool" | "boolean" => "pg_catalog.bool",
        "json" => "pg_catalog.json",
        "jsonb" => "pg_catalog.jsonb",
        "uuid" => "pg_catalog.uuid",
        "date" => "pg_catalog.date",
        "time" => "pg_catalog.time",
        "timetz" => "pg_catalog.timetz",
        "timestamp" => "pg_catalog.timestamp",
        "timestamptz" => "pg_catalog.timestamptz",
        "interval" => "pg_catalog.interval",
        _ => return Err(refuse(400, "42704", format!("type \"{name}\" does not exist"))),
    })
}

/// The relationship from `parent` to the relation named `target`, as PostgREST finds it: many-to-one
/// and one-to-one through a key of either side, many-to-many through a junction whose two keys lie
/// in one unique key. A hint names the constraint, a key column, or the junction.
fn relationship(
    schema: &Schema,
    parent: RelationId,
    target: &str,
    hint: Option<&str>,
) -> Result<(RelationId, Link), PlanError> {
    let named = |h: &str, fk: &crate::schema::ForeignKey| {
        fk.name == h || (fk.from_columns.len() == 1 && (fk.from_columns[0] == h || fk.to_columns[0] == h))
    };
    let pairs =
        |a: &[String], b: &[String]| -> Vec<(String, String)> { a.iter().cloned().zip(b.iter().cloned()).collect() };
    let fks = schema.foreign_keys();
    let mut found: Vec<(RelationId, Link)> = Vec::new();
    for fk in fks {
        if hint.is_some_and(|h| !named(h, fk)) {
            continue;
        }
        if fk.from == parent && schema.relation(fk.to).name == target {
            found.push((fk.to, Link::Direct { pairs: pairs(&fk.from_columns, &fk.to_columns), many: false }));
        }
        if fk.to == parent && schema.relation(fk.from).name == target {
            let many = !schema.relation(fk.from).is_unique(&fk.from_columns);
            found.push((fk.from, Link::Direct { pairs: pairs(&fk.to_columns, &fk.from_columns), many }));
        }
    }
    for (i, a) in fks.iter().enumerate() {
        if a.to != parent || a.from == parent {
            continue;
        }
        for (k, b) in fks.iter().enumerate() {
            if k == i || b.from != a.from || schema.relation(b.to).name != target {
                continue;
            }
            let junction = schema.relation(a.from);
            let mut columns = a.from_columns.clone();
            columns.extend(b.from_columns.iter().cloned());
            if !junction.in_one_unique_key(&columns) {
                continue;
            }
            if hint.is_some_and(|h| h != junction.name && h != a.name && h != b.name) {
                continue;
            }
            found.push((
                b.to,
                Link::Junction {
                    junction: a.from,
                    parent: pairs(&a.from_columns, &a.to_columns),
                    child: pairs(&b.from_columns, &b.to_columns),
                },
            ));
        }
    }
    let name = &schema.relation(parent).name;
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(refuse(
            400,
            "PGRST200",
            format!("Could not find a relationship between '{name}' and '{target}' in the schema cache"),
        )),
        _ => Err(refuse(
            300,
            "PGRST201",
            format!("Could not embed because more than one relationship was found for '{name}' and '{target}'"),
        )),
    }
}

/// Puts each filter, order, limit and offset on the node its path names.
fn attach<'q>(root: &mut Node<'q>, query: &'q Query) -> Result<(), PlanError> {
    for c in &query.conditions {
        find(root, &c.path)?.conditions.push(&c.value);
    }
    for o in &query.order {
        let node = find(root, &o.path)?;
        if node.order.is_none() {
            node.order = Some(o.value.as_slice());
        }
    }
    for l in &query.limit {
        find(root, &l.path)?.limit = Some(l.value);
    }
    for o in &query.offset {
        find(root, &o.path)?.offset = Some(o.value);
    }
    Ok(())
}

fn find<'n, 'q>(root: &'n mut Node<'q>, path: &[String]) -> Result<&'n mut Node<'q>, PlanError> {
    let mut node = root;
    for name in path {
        node = match node.items.iter_mut().find_map(|i| match i {
            Item::Embed(e) if e.key == *name => Some(&mut e.node),
            _ => None,
        }) {
            Some(next) => next,
            None => {
                return Err(refuse(400, "PGRST108", format!("'{name}' is not an embedded resource in this request")));
            }
        };
    }
    Ok(node)
}

fn embed_of<'a, 'q>(node: &'a Node<'q>, key: &str) -> Option<&'a Embed<'q>> {
    node.items.iter().find_map(|i| match i {
        Item::Embed(e) if e.key == key => Some(&**e),
        _ => None,
    })
}

fn count_key(node: &Node<'_>) -> Option<String> {
    match node.items.as_slice() {
        [Item::Count { key }] => Some(key.clone()),
        _ => None,
    }
}

// SQL.

pub(crate) fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `{"a","b\"c"}`: every element quoted, so Postgres reads none of them as NULL or as syntax.
fn array_literal(items: &[String]) -> String {
    let quoted: Vec<String> =
        items.iter().map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))).collect();
    format!("{{{}}}", quoted.join(","))
}

/// `like` patterns use `*` for `%`, as in PostgREST (a URL keeps `%` for escapes).
fn like_pattern(op: Op, value: &str) -> String {
    if matches!(op, Op::Like | Op::Ilike) { value.replace('*', "%") } else { value.to_owned() }
}

fn sql_op(op: Op) -> &'static str {
    match op {
        Op::Eq | Op::In | Op::Is | Op::IsDistinct | Op::Fts | Op::Plfts | Op::Phfts | Op::Wfts => "=",
        Op::Neq => "<>",
        Op::Gt => ">",
        Op::Gte => ">=",
        Op::Lt => "<",
        Op::Lte => "<=",
        Op::Like => "LIKE",
        Op::Ilike => "ILIKE",
        Op::Match => "~",
        Op::Imatch => "~*",
        Op::Cs => "@>",
        Op::Cd => "<@",
        Op::Ov => "&&",
        Op::Sl => "<<",
        Op::Sr => ">>",
        Op::Nxr => "&<",
        Op::Nxl => "&>",
        Op::Adj => "-|-",
    }
}

/// The type of a field's value and of an array of them: the column's, text after `->>`, the
/// column's JSON type after `->`. 0 lets Postgres infer it.
fn value_types(column: &Column, json: &[JsonStep]) -> (u32, u32) {
    match json.last() {
        None => (column.type_oid, column.array_oid),
        Some(step) if step.text => (oid::TEXT, oid::TEXT_ARRAY),
        Some(_) => match column.type_oid {
            oid::JSONB => (oid::JSONB, oid::JSONB_ARRAY),
            oid::JSON => (oid::JSON, oid::JSON_ARRAY),
            _ => (0, 0),
        },
    }
}

/// One JSON object from (key parameter, value) pairs, in their order. Past 50 pairs the objects
/// are joined as text.
fn object(pairs: &[(String, String)]) -> String {
    let chunks: Vec<String> = pairs
        .chunks(PAIRS_PER_OBJECT)
        .map(|c| {
            let args: Vec<String> = c.iter().map(|(k, v)| format!("{k}, {v}")).collect();
            format!("pg_catalog.json_build_object({})", args.join(", "))
        })
        .collect();
    match chunks.split_first() {
        None => "pg_catalog.json_build_object()".to_owned(),
        Some((first, rest)) => rest.iter().fold(first.clone(), |acc, c| {
            format!(
                "(pg_catalog.left(({acc})::pg_catalog.text, -1) || ',' || pg_catalog.substr(({c})::pg_catalog.text, 2))::pg_catalog.json"
            )
        }),
    }
}

/// The columns a level's JSON reads from its page: `alias."name"`, or at the top level
/// `alias.cN`, where the page also holds the window column `n`.
struct Row {
    alias: String,
    generated: bool,
    columns: Vec<String>,
}

impl Row {
    fn new(alias: &str, generated: bool) -> Self {
        Self { alias: alias.to_owned(), generated, columns: Vec::new() }
    }

    fn col(&mut self, name: &str) -> String {
        let i = match self.columns.iter().position(|c| c == name) {
            Some(i) => i,
            None => {
                self.columns.push(name.to_owned());
                self.columns.len() - 1
            }
        };
        if self.generated { format!("{}.c{}", self.alias, i + 1) } else { format!("{}.{}", self.alias, ident(name)) }
    }

    /// The page's select list, on the table alias `t`.
    fn projection(&self, t: &str) -> String {
        let columns: Vec<String> =
            self.columns
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if self.generated { format!("{t}.{} AS c{}", ident(c), i + 1) } else { format!("{t}.{}", ident(c)) }
                })
                .collect();
        columns.join(", ")
    }
}

/// Where a join reads the parent's columns: its row (after the page) or its table (inside it).
enum Parent<'r> {
    Row(&'r mut Row),
    Table(&'r str),
}

impl Parent<'_> {
    fn col(&mut self, name: &str) -> String {
        match self {
            Self::Row(r) => r.col(name),
            Self::Table(t) => format!("{t}.{}", ident(name)),
        }
    }
}

struct Writer<'s> {
    schema: &'s Schema,
    limits: &'s PlanLimits,
    role: Role,
    params: Vec<Param>,
    aliases: usize,
}

impl Writer<'_> {
    fn param(&mut self, value: impl Into<String>, type_oid: u32) -> String {
        self.params.push(Param { value: value.into(), type_oid });
        format!("${}", self.params.len())
    }

    fn alias(&mut self, prefix: &str) -> String {
        self.aliases += 1;
        format!("{prefix}{}", self.aliases)
    }

    fn table(&self, id: RelationId) -> String {
        let r = self.schema.relation(id);
        format!("{}.{}", ident(&r.schema), ident(&r.name))
    }

    fn statement(&mut self, node: &Node<'_>, count: Count) -> Result<String, PlanError> {
        let t = self.alias("t");
        let table = self.table(node.rel);
        if let Some(key) = count_key(node) {
            let k = self.param(key, oid::TEXT);
            let w = self.conditions(node, &t, None)?;
            return Ok(format!(
                "SELECT NULL::pg_catalog.int8 AS total, 1::pg_catalog.int8 AS n, \
                 (SELECT pg_catalog.json_build_object({k}, pg_catalog.count(*)) FROM {table} {t} WHERE {w}) AS j"
            ));
        }
        let a = self.alias("a");
        let mut row = Row::new(&a, true);
        let mut joins = String::new();
        let pairs = self.pairs(node, &mut row, &mut joins)?;
        let json = object(&pairs);
        let w = self.conditions(node, &t, None)?;
        let order = self.order(node, &t)?;
        let cut = self.limit_offset(node)?;
        let total = match count {
            Count::Exact => format!("(SELECT pg_catalog.count(*) FROM {table} {t} WHERE {w})"),
            Count::None => "NULL::pg_catalog.int8".to_owned(),
        };
        let page = format!("SELECT {} FROM {table} {t} WHERE {w}{order}{cut}", row.projection(&t));
        Ok(format!(
            "SELECT c.total, q.n, q.j FROM (SELECT {total} AS total) c LEFT JOIN LATERAL (\
             SELECT {a}.n, {json} AS j FROM (SELECT p.*, pg_catalog.count(*) OVER () AS n FROM ({page}) p) {a}{joins}\
             ) q ON true"
        ))
    }

    /// The JSON pairs of a node's items read from `row`; the lateral joins they need go to `joins`.
    fn pairs(
        &mut self,
        node: &Node<'_>,
        row: &mut Row,
        joins: &mut String,
    ) -> Result<Vec<(String, String)>, PlanError> {
        let mut out = Vec::new();
        for item in &node.items {
            match item {
                Item::Column { key, name, json, cast } => {
                    let mut value = self.json_path(row.col(name), json);
                    if let Some(t) = cast {
                        value = format!("CAST({value} AS {t})");
                    }
                    out.push((self.param(key.clone(), oid::TEXT), value));
                }
                Item::Count { .. } => {
                    return Err(refuse(
                        400,
                        "42803",
                        "count in a select must stand alone: it is an aggregate".to_owned(),
                    ));
                }
                Item::Embed(e) => {
                    let alias = self.alias("e");
                    if e.spread {
                        let (sql, keys) = self.spread(e, row)?;
                        let _ = write!(joins, " LEFT JOIN LATERAL ({sql}) {alias} ON true");
                        for (i, k) in keys.into_iter().enumerate() {
                            out.push((k, format!("{alias}.s{}", i + 1)));
                        }
                    } else {
                        let sql = self.embed(e, row)?;
                        let _ = write!(joins, " LEFT JOIN LATERAL ({sql}) {alias} ON true");
                        let value = if e.link.many() && count_key(&e.node).is_none() {
                            format!("pg_catalog.coalesce({alias}.j, '[]'::pg_catalog.json)")
                        } else {
                            format!("{alias}.j")
                        };
                        out.push((self.param(e.key.clone(), oid::TEXT), value));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The lateral subquery of an embed, answering `j`: an array (to-many), an object (to-one), or
    /// the count of all rows that match.
    fn embed(&mut self, e: &Embed<'_>, parent: &mut Row) -> Result<String, PlanError> {
        let t = self.alias("t");
        let join = self.join(&e.link, &mut Parent::Row(parent), &t);
        let table = self.table(e.node.rel);
        if let Some(key) = count_key(&e.node) {
            let k = self.param(key, oid::TEXT);
            let w = self.conditions(&e.node, &t, Some(join))?;
            let counted = format!("pg_catalog.json_build_object({k}, pg_catalog.count(*))");
            let j = if e.link.many() { format!("pg_catalog.json_build_array({counted})") } else { counted };
            return Ok(format!("SELECT {j} AS j FROM {table} {t} WHERE {w}"));
        }
        let a = self.alias("a");
        let mut row = Row::new(&a, false);
        let mut joins = String::new();
        let pairs = self.pairs(&e.node, &mut row, &mut joins)?;
        let json = object(&pairs);
        let many = e.link.many();
        let page = self.page(&e.node, &row, &t, join, !many)?;
        let rows = format!("SELECT {json} AS j FROM ({page}) {a}{joins}");
        if !many {
            return Ok(rows);
        }
        let cap = self.limits.embed_bytes;
        Ok(format!(
            "SELECT pg_catalog.json_agg(CASE WHEN x.s > {cap} THEN {EMBED_TOO_LARGE} ELSE x.j END) AS j \
             FROM (SELECT y.j, pg_catalog.sum(pg_catalog.pg_column_size(y.j)) OVER (ROWS UNBOUNDED PRECEDING) AS s \
             FROM ({rows}) y) x"
        ))
    }

    /// The lateral subquery of a spread (to-one): its values as columns `s1…`, and their keys.
    fn spread(&mut self, e: &Embed<'_>, parent: &mut Row) -> Result<(String, Vec<String>), PlanError> {
        if count_key(&e.node).is_some() {
            return Err(refuse(400, "42803", format!("count cannot be spread from '{}'", e.key)));
        }
        let t = self.alias("t");
        let join = self.join(&e.link, &mut Parent::Row(parent), &t);
        let a = self.alias("a");
        let mut row = Row::new(&a, false);
        let mut joins = String::new();
        let pairs = self.pairs(&e.node, &mut row, &mut joins)?;
        let page = self.page(&e.node, &row, &t, join, true)?;
        let columns: Vec<String> = pairs.iter().enumerate().map(|(i, (_, v))| format!("{v} AS s{}", i + 1)).collect();
        let keys = pairs.into_iter().map(|(k, _)| k).collect();
        Ok((format!("SELECT {} FROM ({page}) {a}{joins}", columns.join(", ")), keys))
    }

    /// `SELECT <columns> FROM <table> t WHERE <join and conditions> ORDER BY … LIMIT …`
    fn page(&mut self, node: &Node<'_>, row: &Row, t: &str, join: String, one: bool) -> Result<String, PlanError> {
        let w = self.conditions(node, t, Some(join))?;
        let order = self.order(node, t)?;
        let cut = if one { " LIMIT 1".to_owned() } else { self.limit_offset(node)? };
        Ok(format!("SELECT {} FROM {} {t} WHERE {w}{order}{cut}", row.projection(t), self.table(node.rel)))
    }

    /// Child rows of `link` for the table alias `t`, reading the parent through `parent`.
    fn join(&mut self, link: &Link, parent: &mut Parent<'_>, t: &str) -> String {
        match link {
            Link::Direct { pairs, .. } => {
                let on: Vec<String> =
                    pairs.iter().map(|(p, c)| format!("{t}.{} = {}", ident(c), parent.col(p))).collect();
                on.join(" AND ")
            }
            Link::Junction { junction, parent: to_parent, child: to_child } => {
                let j = self.alias("j");
                let mut on: Vec<String> =
                    to_parent.iter().map(|(jc, pc)| format!("{j}.{} = {}", ident(jc), parent.col(pc))).collect();
                on.extend(to_child.iter().map(|(jc, cc)| format!("{j}.{} = {t}.{}", ident(jc), ident(cc))));
                format!("EXISTS (SELECT 1 FROM {} {j} WHERE {})", self.table(*junction), on.join(" AND "))
            }
        }
    }

    /// `EXISTS` of an embed's rows (its own filters and inner embeds included) for the parent
    /// table alias `t`.
    fn exists(&mut self, e: &Embed<'_>, t: &str) -> Result<String, PlanError> {
        let x = self.alias("x");
        let join = self.join(&e.link, &mut Parent::Table(t), &x);
        let w = self.conditions(&e.node, &x, Some(join))?;
        Ok(format!("EXISTS (SELECT 1 FROM {} {x} WHERE {w})", self.table(e.node.rel)))
    }

    /// The WHERE of a node on table alias `t`: the join, its filters, its inner embeds.
    fn conditions(&mut self, node: &Node<'_>, t: &str, join: Option<String>) -> Result<String, PlanError> {
        let mut parts: Vec<String> = join.into_iter().collect();
        for c in &node.conditions {
            parts.push(self.condition(node, c, t)?);
        }
        for item in &node.items {
            if let Item::Embed(e) = item
                && e.inner
            {
                parts.push(self.exists(e, t)?);
            }
        }
        Ok(if parts.is_empty() { "true".to_owned() } else { parts.join(" AND ") })
    }

    fn condition(&mut self, node: &Node<'_>, c: &Condition, t: &str) -> Result<String, PlanError> {
        match c {
            Condition::Logic { negate, all, items } => {
                let parts = items.iter().map(|i| self.condition(node, i, t)).collect::<Result<Vec<_>, _>>()?;
                let joined = parts.join(if *all { " AND " } else { " OR " });
                Ok(if *negate { format!("NOT ({joined})") } else { format!("({joined})") })
            }
            Condition::Filter { field, negate, op, operand } => {
                let schema = self.schema;
                let relation = schema.relation(node.rel);
                let sql = match relation.column(&field.name) {
                    Some(column) => self.filter(t, column, field, *op, operand),
                    // `posts=is.null` / `posts=not.is.null`: rows without / with embedded rows.
                    None => match (embed_of(node, &field.name), operand) {
                        (Some(e), Operand::Is(v @ (IsValue::Null | IsValue::NotNull))) if field.json.is_empty() => {
                            let exists = self.exists(e, t)?;
                            if *v == IsValue::Null { format!("NOT {exists}") } else { exists }
                        }
                        _ => return Err(no_column(&relation.name, &field.name)),
                    },
                };
                Ok(if *negate { format!("NOT ({sql})") } else { sql })
            }
        }
    }

    fn filter(&mut self, t: &str, column: &Column, field: &Field, op: Op, operand: &Operand) -> String {
        let target = self.json_path(format!("{t}.{}", ident(&column.name)), &field.json);
        let (value_type, array_type) = value_types(column, &field.json);
        let text_op = matches!(op, Op::Like | Op::Ilike | Op::Match | Op::Imatch);
        match operand {
            Operand::Is(v) => {
                let what = match v {
                    IsValue::Null => "NULL",
                    IsValue::NotNull => "NOT NULL",
                    IsValue::True => "TRUE",
                    IsValue::False => "FALSE",
                    IsValue::Unknown => "UNKNOWN",
                };
                format!("{target} IS {what}")
            }
            Operand::List(items) => {
                let p = self.param(array_literal(items), array_type);
                format!("{target} = ANY ({p})")
            }
            Operand::Quantified { all, text } => {
                let p = self.param(like_pattern(op, text), if text_op { oid::TEXT_ARRAY } else { array_type });
                format!("{target} {} {} ({p})", sql_op(op), if *all { "ALL" } else { "ANY" })
            }
            Operand::Search { config, text } => {
                let function = match op {
                    Op::Plfts => "plainto_tsquery",
                    Op::Phfts => "phraseto_tsquery",
                    Op::Wfts => "websearch_to_tsquery",
                    _ => "to_tsquery",
                };
                let v = self.param(text.clone(), oid::TEXT);
                let query = match config {
                    Some(c) => {
                        let c = self.param(c.clone(), oid::REGCONFIG);
                        format!("pg_catalog.{function}({c}, {v})")
                    }
                    None => format!("pg_catalog.{function}({v})"),
                };
                format!("{target} @@ {query}")
            }
            Operand::Value(v) => {
                let p = self.param(like_pattern(op, v), if text_op { oid::TEXT } else { value_type });
                if op == Op::IsDistinct {
                    format!("{target} IS DISTINCT FROM {p}")
                } else {
                    format!("{target} {} {p}", sql_op(op))
                }
            }
        }
    }

    fn json_path(&mut self, mut expr: String, json: &[JsonStep]) -> String {
        for step in json {
            let key = match &step.key {
                JsonKey::Name(k) => self.param(k.clone(), oid::TEXT),
                JsonKey::Index(i) => self.param(i.to_string(), oid::INT4),
            };
            let arrow = if step.text { "->>" } else { "->" };
            expr = format!("({expr}{arrow}{key})");
        }
        expr
    }

    fn order(&mut self, node: &Node<'_>, t: &str) -> Result<String, PlanError> {
        let Some(terms) = node.order else { return Ok(String::new()) };
        let schema = self.schema;
        let relation = schema.relation(node.rel);
        let mut parts = Vec::new();
        for term in terms {
            let expr = match &term.relation {
                None => {
                    let column =
                        relation.column(&term.field.name).ok_or_else(|| no_column(&relation.name, &term.field.name))?;
                    self.json_path(format!("{t}.{}", ident(&column.name)), &term.field.json)
                }
                Some(r) => {
                    let Some(e) = embed_of(node, r).filter(|e| !e.link.many() && !e.spread) else {
                        return Err(PlanError {
                            status: 400,
                            code: "PGRST118",
                            message: format!("A related order on '{r}' is not possible"),
                            details: Some(format!(
                                "'{}' and '{r}' do not form a many-to-one or one-to-one relationship in this request",
                                relation.name
                            )),
                        });
                    };
                    let child = schema.relation(e.node.rel);
                    let column =
                        child.column(&term.field.name).ok_or_else(|| no_column(&child.name, &term.field.name))?;
                    let o = self.alias("o");
                    let value = self.json_path(format!("{o}.{}", ident(&column.name)), &term.field.json);
                    let join = self.join(&e.link, &mut Parent::Table(t), &o);
                    format!("(SELECT {value} FROM {} {o} WHERE {join} LIMIT 1)", self.table(e.node.rel))
                }
            };
            let direction = if term.descending { " DESC" } else { "" };
            let nulls = match term.nulls_first {
                Some(true) => " NULLS FIRST",
                Some(false) => " NULLS LAST",
                None => "",
            };
            parts.push(format!("{expr}{direction}{nulls}"));
        }
        Ok(format!(" ORDER BY {}", parts.join(", ")))
    }

    fn limit_offset(&self, node: &Node<'_>) -> Result<String, PlanError> {
        let limit = node.limit.map_or(self.limits.max_rows, |l| l.min(self.limits.max_rows));
        let offset = node.offset.unwrap_or(0);
        if self.role != Role::Service && offset > self.limits.max_offset {
            return Err(refuse(416, "PGRST103", format!("offset is at most {}", self.limits.max_offset)));
        }
        Ok(if offset > 0 { format!(" LIMIT {limit} OFFSET {offset}") } else { format!(" LIMIT {limit}") })
    }
}

#[cfg(test)]
mod tests;
