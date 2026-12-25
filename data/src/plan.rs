//! The plan of a read: one SQL statement and its parameters, from a parsed query and the schema
//! cache.
//!
//! **No byte of the request reaches the SQL text.** Names are looked up in the [`Schema`] and the
//! cached name is quoted; operators and casts come from fixed tables; every value, alias and JSON
//! key is a parameter, typed by oid; numbers are formatted here.
//!
//! **What a request turns into is bounded, not only what it says.** `*` becomes a value per column
//! and a filter on an embed repeats that embed's conditions, so the planner counts what it writes:
//! embeds, values, conditions (those inside each `EXISTS` included) and parameters, each checked
//! before it is written.
//!
//! The statement answers rows of two columns:
//! - `total` (int8): with `count=exact`, the number of rows that match, the same in every row; null
//!   otherwise;
//! - `j` (json): one row of the answer. With `count=exact` an empty page is one row without it, for
//!   its `total`.
//!
//! Who reads the rows counts them. A count in the statement (`count(*) OVER ()`) would make Postgres
//! hold the whole page before its first row goes out.
//!
//! The page is cut first (filters, order, limit), and the JSON of each row and its embeds is built
//! after it, row by row, so rows stream. Before a row's JSON is built, the stored size of its text,
//! `bytea` and JSON columns is checked against the cap of its level. Every embedded level has the
//! row limit per parent, and a to-many level keeps a running sum of the built JSON's size: past the
//! cap a platform function raises `54000`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::marker::PhantomData;

use crate::body::Text;
use crate::parse::{Condition, Field, IsValue, Join, JsonKey, JsonStep, Op, Operand, OrderTerm, Query, SelectItem};
use crate::schema::{Column, ForeignKey, RelationId, Schema, oid};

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
    /// Bytes of built JSON in one embedded array, and of one embedded row's stored values.
    pub embed_bytes: u64,
    /// Bytes of one top-level row's stored values (the answer's limit).
    pub answer_bytes: u64,
    /// Embedded resources in one request.
    pub max_embeds: usize,
    /// Values in the answer's objects (`*` counts each column) and parameters of the statement.
    pub max_values: usize,
    /// Conditions the statement holds, those inside each `EXISTS` included.
    pub max_conditions: usize,
    /// Bytes of the statement's text. The other limits bound a read's (names of 63 bytes come to about
    /// 1 MiB); an insert repeats its columns for each set of keys.
    pub max_sql: usize,
}

impl Default for PlanLimits {
    fn default() -> Self {
        Self {
            max_rows: 1000,
            max_offset: 100_000,
            embed_bytes: 2_621_440,
            answer_bytes: 8_388_608,
            max_embeds: 50,
            max_values: 4000,
            max_conditions: 500,
            max_sql: 512 << 10,
        }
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
    pub value: Text,
    pub type_oid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub sql: String,
    pub params: Vec<Param>,
}

impl Plan {
    /// What it takes in memory while it runs, without the request's body.
    pub fn weight(&self) -> usize {
        // Each parameter, and its places in the lists of types and of values that are sent.
        let each = size_of::<Param>() + size_of::<u32>() + size_of::<Option<&[u8]>>();
        self.sql.capacity() + self.params.iter().map(|p| each + p.value.own()).sum::<usize>()
    }

    /// Whether a parameter is a piece of the request's body, which then stays whole.
    pub fn holds_body(&self) -> bool {
        self.params.iter().any(|p| matches!(p.value, Text::Body(_)))
    }
}

/// A refusal, as PostgREST answers it. Like [`crate::parse::ParseError`], its message may repeat
/// names from the request: send it, never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// Text, or for `PGRST201` the list of the relationships found.
    pub details: Option<serde_json::Value>,
    pub hint: Option<String>,
}

fn refuse(status: u16, code: &'static str, message: String) -> PlanError {
    PlanError { status, code, message, details: None, hint: None }
}

fn too_many(what: &str, limit: usize) -> PlanError {
    refuse(400, "PGRST100", format!("too many {what}: at most {limit}"))
}

fn too_long(limit: usize) -> PlanError {
    let message = format!("the statement for this request is longer than {} KiB: ask for fewer columns", limit >> 10);
    refuse(400, "PGRST100", message)
}

/// The longest name of a body that a message repeats, in characters: twice what one of Postgres can have.
const NAME_MAX: usize = 126;

/// A name of a body as a message repeats it. (Those of the address are as short as a request's head.)
fn short(name: &str) -> Cow<'_, str> {
    match name.char_indices().nth(NAME_MAX) {
        Some((end, _)) => Cow::Owned(format!("{}\u{2026}", &name[..end])),
        None => Cow::Borrowed(name),
    }
}

/// The function a level calls when it passes its cap. It lives in `auth`, next to `auth.uid()`,
/// which the API's roles use anyway: they get no USAGE on the platform's own schema.
pub const EMBED_TOO_LARGE: &str = "auth.data_api_embed_too_large()";

/// What it says.
pub const EMBED_TOO_LARGE_SAYS: &str =
    "embedded result too large: select fewer rows or columns, or give the database more memory";

/// Its definition, as the node applies it with the Data API's roles (there also owned by `postgres`).
/// `STABLE PARALLEL SAFE`: a function's default, `VOLATILE PARALLEL UNSAFE`, would take the parallel
/// plan away from every statement that names it (`tests/embed.rs`). Not `IMMUTABLE`: the planner
/// could run it while planning.
pub const EMBED_TOO_LARGE_SQL: &str = "CREATE OR REPLACE FUNCTION auth.data_api_embed_too_large() \
RETURNS pg_catalog.json LANGUAGE plpgsql STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $f$ BEGIN \
RAISE EXCEPTION USING ERRCODE = '54000', MESSAGE = 'embedded result too large: select fewer rows or columns, or give the database more memory'; \
END $f$; \
REVOKE ALL ON FUNCTION auth.data_api_embed_too_large() FROM PUBLIC; \
GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon, authenticated, service_role;";

/// The arguments of one `json_build_object` (Postgres takes at most 100).
const PAIRS_PER_OBJECT: usize = 50;

/// From so many values on a statement is long ([`long`]).
const LONG: usize = 500;

/// Whether the statement of a request may be a long one, which takes milliseconds of the processor to write:
/// by its query as it came, before anything is made of it. A `*` counts as the columns of the widest relation,
/// an embed for the foreign keys that are looked through.
pub fn long(query: &str, schema: &Schema) -> bool {
    let (star, embed) = (schema.widest(), 1 + schema.foreign_keys().len() / 8);
    let bytes = query.as_bytes();
    let read = |i: usize| match bytes[i] {
        b'%' => match bytes.get(i + 1..i + 3) {
            Some(b"2A" | b"2a") => b'*',
            Some(b"2C" | b"2c") => b',',
            Some(b"28") => b'(',
            _ => 0,
        },
        b => b,
    };
    let values = (0..bytes.len()).map(|i| match read(i) {
        b'*' => star,
        b',' => 1,
        b'(' => embed,
        _ => 0,
    });
    values.sum::<usize>() > LONG
}

pub fn plan_read(schema: &Schema, read: &Read<'_>, limits: &PlanLimits) -> Result<Plan, PlanError> {
    let Some(root) = schema.find(read.schema, read.relation) else {
        return Err(refuse(
            404,
            "PGRST205",
            format!("Could not find the table '{}.{}' in the schema cache", read.schema, read.relation),
        ));
    };
    let mut counts = Counts { limits, values: 0, embeds: 0 };
    let mut node = build(schema, root, &read.query.select, &mut counts)?;
    attach(&mut node, read.query)?;
    let mut w = Writer {
        schema,
        limits,
        role: read.role,
        params: Vec::with_capacity(counts.values),
        aliases: 0,
        conditions: 0,
        placed: HashMap::new(),
        source: None,
    };
    let sql = w.statement(&node, read.count)?;
    finished(sql, w.params, limits)
}

/// The plan, if its text and its parameters are within the limits.
fn finished(sql: String, params: Vec<Param>, limits: &PlanLimits) -> Result<Plan, PlanError> {
    if params.len() > limits.max_values {
        return Err(too_many("parameters", limits.max_values));
    }
    if sql.len() > limits.max_sql {
        return Err(too_long(limits.max_sql));
    }
    Ok(Plan { sql, params })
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
        type_oid: u32,
        json: &'q [JsonStep],
        cast: Option<&'static str>,
        /// The function that reads its stored size, for the check before a row is built.
        size: Option<&'static str>,
    },
    /// `count` where the relation has no such column: the number of rows.
    Count {
        key: String,
    },
    Embed(Box<Embed<'q>>),
}

struct Embed<'q> {
    /// The alias, else the name as written: the JSON key.
    key: String,
    /// The name as written (a table, a foreign key or its column).
    name: String,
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

/// What `build` has made so far, against the limits.
struct Counts<'a> {
    limits: &'a PlanLimits,
    values: usize,
    embeds: usize,
}

impl Counts<'_> {
    fn value(&mut self) -> Result<(), PlanError> {
        self.values += 1;
        if self.values > self.limits.max_values {
            return Err(too_many("selected values", self.limits.max_values));
        }
        Ok(())
    }

    fn embed(&mut self) -> Result<(), PlanError> {
        self.embeds += 1;
        if self.embeds > self.limits.max_embeds {
            return Err(too_many("embedded resources", self.limits.max_embeds));
        }
        Ok(())
    }
}

fn no_column(table: &str, column: &str) -> PlanError {
    refuse(400, "42703", format!("column {table}.{column} does not exist"))
}

fn build<'q>(
    schema: &Schema,
    rel: RelationId,
    select: &'q [SelectItem],
    counts: &mut Counts<'_>,
) -> Result<Node<'q>, PlanError> {
    let relation = schema.relation(rel);
    let named = select.iter().map(|i| if matches!(i, SelectItem::Star) { relation.columns.len() } else { 1 });
    let mut items = Vec::with_capacity(named.sum::<usize>().min(counts.limits.max_values - counts.values));
    for item in select {
        match item {
            SelectItem::Star => {
                for c in &relation.columns {
                    counts.value()?;
                    items.push(Item::Column {
                        key: c.name.clone(),
                        name: c.name.clone(),
                        type_oid: c.type_oid,
                        json: &[],
                        cast: None,
                        size: size_function(c),
                    });
                }
            }
            SelectItem::Column { field, alias, cast } => {
                counts.value()?;
                if field.name == "count" && field.json.is_empty() && relation.column("count").is_none() {
                    items.push(Item::Count { key: alias.clone().unwrap_or_else(|| "count".to_owned()) });
                    continue;
                }
                let Some(column) = relation.column(&field.name) else {
                    return Err(no_column(&relation.name, &field.name));
                };
                let cast = cast.as_deref().map(cast_type).transpose()?;
                let key = alias.clone().unwrap_or_else(|| default_key(field));
                items.push(Item::Column {
                    key,
                    name: column.name.clone(),
                    type_oid: column.type_oid,
                    json: field.json.as_slice(),
                    cast,
                    size: size_function(column),
                });
            }
            SelectItem::Embed { relation: target, alias, hint, join, spread, select } => {
                counts.embed()?;
                counts.value()?;
                let (child, link) = relationship(schema, rel, target, hint.as_deref())?;
                if *spread && link.many() {
                    return Err(PlanError {
                        status: 400,
                        code: "PGRST119",
                        message: format!("A spread operation on '{target}' is not possible"),
                        details: Some(serde_json::Value::String(format!(
                            "'{}' and '{target}' do not form a many-to-one or one-to-one relationship",
                            relation.name
                        ))),
                        hint: None,
                    });
                }
                let node = build(schema, child, select, counts)?;
                items.push(Item::Embed(Box::new(Embed {
                    key: alias.clone().unwrap_or_else(|| target.clone()),
                    name: target.clone(),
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

fn single(columns: &[String], name: &str) -> bool {
    columns.len() == 1 && columns[0] == name
}

/// The relationship from `parent` to `target`, as PostgREST's `findRel` finds it.
///
/// - `target` names a table, or a foreign key by its constraint or its one column
///   (`author:author_id(name)`).
/// - Many-to-one and one-to-one through a key of either side, many-to-many through a junction
///   whose two keys lie in one unique key.
/// - In a table that refers to itself, the table's name means the children (one-to-many) and the
///   key's name the parent (many-to-one).
/// - A hint names the constraint, a key column, the referenced column, or the junction.
fn relationship(
    schema: &Schema,
    parent: RelationId,
    target: &str,
    hint: Option<&str>,
) -> Result<(RelationId, Link), PlanError> {
    let hinted =
        |fk: &ForeignKey| hint.is_none_or(|h| fk.name == h || single(&fk.from_columns, h) || single(&fk.to_columns, h));
    let pairs =
        |a: &[String], b: &[String]| -> Vec<(String, String)> { a.iter().cloned().zip(b.iter().cloned()).collect() };
    let fks = schema.foreign_keys();
    let mut found: Vec<(RelationId, Link)> = Vec::new();
    // For PGRST201, as PostgREST lists them: cardinality, relationship, the name a hint would use,
    // the related table.
    let mut described: Vec<(&'static str, String, String, String)> = Vec::new();
    let cols = |c: &[String]| c.join(", ");
    let parent_name = &schema.relation(parent).name;
    for fk in fks {
        if !hinted(fk) {
            continue;
        }
        let by_key = fk.name == target || single(&fk.from_columns, target);
        let itself = fk.from == fk.to;
        // The parent holds the key.
        if fk.from == parent && (by_key || (!itself && schema.relation(fk.to).name == target)) {
            found.push((fk.to, Link::Direct { pairs: pairs(&fk.from_columns, &fk.to_columns), many: false }));
            let to = &schema.relation(fk.to).name;
            let one = schema.relation(fk.from).is_unique(&fk.from_columns);
            described.push((
                if one { "one-to-one" } else { "many-to-one" },
                format!(
                    "{} using {parent_name}({}) and {to}({})",
                    fk.name,
                    cols(&fk.from_columns),
                    cols(&fk.to_columns)
                ),
                fk.name.clone(),
                to.clone(),
            ));
        }
        // The child holds the key.
        if fk.to == parent && (schema.relation(fk.from).name == target || (!itself && by_key)) {
            let many = !schema.relation(fk.from).is_unique(&fk.from_columns);
            found.push((fk.from, Link::Direct { pairs: pairs(&fk.to_columns, &fk.from_columns), many }));
            let from = &schema.relation(fk.from).name;
            described.push((
                if many { "one-to-many" } else { "one-to-one" },
                format!(
                    "{} using {parent_name}({}) and {from}({})",
                    fk.name,
                    cols(&fk.to_columns),
                    cols(&fk.from_columns)
                ),
                fk.name.clone(),
                from.clone(),
            ));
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
            described.push((
                "many-to-many",
                format!(
                    "{} using {}({}) and {}({})",
                    junction.name,
                    a.name,
                    cols(&a.from_columns),
                    b.name,
                    cols(&b.from_columns)
                ),
                junction.name.clone(),
                schema.relation(b.to).name.clone(),
            ));
        }
    }
    let name = parent_name;
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => {
            let using = hint.map(|h| format!("' using the hint '{h}")).unwrap_or_default();
            let mut e = refuse(
                400,
                "PGRST200",
                format!("Could not find a relationship between '{name}' and '{target}' in the schema cache"),
            );
            e.details = Some(serde_json::Value::String(format!(
                "Searched for a foreign key relationship between '{name}' and '{target}{using}' in the schema '{}', \
                 but no matches were found.",
                schema.relation(parent).schema
            )));
            Err(e)
        }
        _ => {
            let mut e = refuse(
                300,
                "PGRST201",
                format!("Could not embed because more than one relationship was found for '{name}' and '{target}'"),
            );
            let listed = described
                .iter()
                .map(|(cardinality, relationship, _, to)| {
                    serde_json::json!({
                        "cardinality": cardinality,
                        "embedding": format!("{name} with {to}"),
                        "relationship": relationship,
                    })
                })
                .collect();
            e.details = Some(serde_json::Value::Array(listed));
            let names: Vec<String> = described.iter().map(|(_, _, h, to)| format!("'{to}!{h}'")).collect();
            let first = described.first().map_or(target, |d| d.3.as_str());
            e.hint = Some(format!(
                "Try changing '{first}' to one of the following: {}. Find the desired relationship in the 'details' \
                 key.",
                names.join(", ")
            ));
            Err(e)
        }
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

/// A path names each embed by its name as written or its alias, the first that fits.
fn find<'n, 'q>(root: &'n mut Node<'q>, path: &[String]) -> Result<&'n mut Node<'q>, PlanError> {
    let mut node = root;
    for name in path {
        node = match node.items.iter_mut().find_map(|i| match i {
            Item::Embed(e) if e.name == *name || e.key == *name => Some(&mut e.node),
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

/// The embed a related order or an `x=is.null` names: by its alias, else its name.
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
    let mut out = String::with_capacity(name.len() + 2);
    push_ident(&mut out, name);
    out
}

fn push_ident(out: &mut String, name: &str) {
    out.push('"');
    for (i, part) in name.split('"').enumerate() {
        out.push_str(if i > 0 { "\"\"" } else { "" });
        out.push_str(part);
    }
    out.push('"');
}

/// `table."column"`.
fn column_of(table: &str, name: &str) -> String {
    let mut out = String::with_capacity(table.len() + name.len() + 3);
    out.push_str(table);
    out.push('.');
    push_ident(&mut out, name);
    out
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

/// The type of a field's value and of an array of them: the column's; text after `->>`; after
/// `->` the column's JSON type, or `jsonb` (a column that is not JSON goes through `to_jsonb`).
fn value_types(column: &Column, json: &[JsonStep]) -> (u32, u32) {
    match json.last() {
        None => (column.type_oid, column.array_oid),
        Some(step) if step.text => (oid::TEXT, oid::TEXT_ARRAY),
        Some(_) if column.type_oid == oid::JSON => (oid::JSON, oid::JSON_ARRAY),
        Some(_) => (oid::JSONB, oid::JSONB_ARRAY),
    }
}

/// The function that reads a stored value's size without building it, for every type of variable
/// length: `octet_length` of text and `bytea` (from the TOAST header), `pg_column_size` of all
/// others (the stored, maybe compressed size: a lower bound of the built one, so above the cap it
/// can already refuse). Values of fixed length are small.
fn size_function(column: &Column) -> Option<&'static str> {
    match column.type_oid {
        oid::TEXT | oid::VARCHAR | oid::BPCHAR | oid::BYTEA => Some("pg_catalog.octet_length"),
        _ if column.variable_length => Some("pg_catalog.pg_column_size"),
        _ => None,
    }
}

/// An embed that selects nothing, or only embeds that select nothing (`posts(comments())`): it
/// serves `posts=is.null`, and is not in the answer.
fn selects_nothing(node: &Node<'_>) -> bool {
    node.items.iter().all(|i| matches!(i, Item::Embed(e) if selects_nothing(&e.node)))
}

/// The stored size of a value, 0 for null.
fn stored_size(function: &str, value: &str) -> String {
    format!("COALESCE({function}({value})::pg_catalog.int8, 0)")
}

fn size_sum(terms: &[String]) -> Option<String> {
    if terms.is_empty() { None } else { Some(format!("({})", terms.join(" + "))) }
}

/// `json`, unless the stored values of the row are already larger than `cap`.
fn checked(json: String, sizes: &[String], cap: u64) -> String {
    match size_sum(sizes) {
        Some(sum) => format!("CASE WHEN {sum} > {cap} THEN {EMBED_TOO_LARGE} ELSE {json} END"),
        None => json,
    }
}

/// A JSON object of keys and values. `json_build_object` takes 50 pairs: more are several objects, whose texts
/// are joined once, so a wide row costs what it is long.
fn object(pairs: &[(String, String)]) -> String {
    let mut sql = String::with_capacity(pairs.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>() + 256);
    let build = |sql: &mut String, pairs: &[(String, String)]| {
        sql.push_str("pg_catalog.json_build_object(");
        for (i, (key, value)) in pairs.iter().enumerate() {
            sql.push_str(if i > 0 { ", " } else { "" });
            sql.push_str(key);
            sql.push_str(", ");
            sql.push_str(value);
        }
        sql.push(')');
    };
    if pairs.len() <= PAIRS_PER_OBJECT {
        build(&mut sql, pairs);
        return sql;
    }
    sql.push_str("('{' || pg_catalog.array_to_string(ARRAY[");
    for (i, some) in pairs.chunks(PAIRS_PER_OBJECT).enumerate() {
        sql.push_str(if i > 0 { ", " } else { "" });
        sql.push_str("pg_catalog.left(pg_catalog.substr((");
        build(&mut sql, some);
        sql.push_str(")::pg_catalog.text, 2), -1)");
    }
    sql.push_str("], ',') || '}')::pg_catalog.json");
    sql
}

/// The columns a level's JSON reads from its page, each once: `alias."name"`.
struct Row {
    alias: String,
    columns: Vec<String>,
    /// The same names, once there are more than [`FEW`].
    known: HashSet<String>,
}

/// Up to so many names are compared one by one.
const FEW: usize = 32;

impl Row {
    fn new(alias: &str) -> Self {
        Self { alias: alias.to_owned(), columns: Vec::new(), known: HashSet::new() }
    }

    fn col(&mut self, name: &str) -> String {
        let known =
            if self.known.is_empty() { self.columns.iter().any(|c| c == name) } else { self.known.contains(name) };
        if !known {
            self.columns.push(name.to_owned());
            if self.columns.len() == FEW {
                self.known.extend(self.columns.iter().cloned());
            } else if self.columns.len() > FEW {
                self.known.insert(name.to_owned());
            }
        }
        column_of(&self.alias, name)
    }

    /// The page's select list, on the table alias `t`.
    fn projection(&self, t: &str) -> String {
        let columns: Vec<String> = self.columns.iter().map(|c| column_of(t, c)).collect();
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
            Self::Table(t) => column_of(t, name),
        }
    }
}

/// A level's JSON: (key, value) pairs, and the stored sizes to check before it is built.
struct Object {
    pairs: Vec<(String, String)>,
    sizes: Vec<String>,
}

struct Writer<'s, 'q> {
    schema: &'s Schema,
    limits: &'s PlanLimits,
    role: Role,
    params: Vec<Param>,
    aliases: usize,
    /// Conditions and `EXISTS` written so far.
    conditions: usize,
    /// The parameter of each value of the request already written, by its place in the request:
    /// an `EXISTS` repeats an embed's filters, and each repeat reuses the parameter, so the
    /// parameters never hold more bytes than the request. By place, not by value: `a=eq.1&b=eq.1`
    /// and `a=eq.1&b=eq.2` stay one statement text.
    placed: HashMap<Place<'q>, String>,
    /// What the top level reads instead of its relation: a function's call (`rpc`).
    source: Option<String>,
}

/// Where a parameter's value stands in the request: the address of the parsed value and which
/// part of it. The lifetime holds it to the request: a temporary value could reuse an address, and
/// a filter would get another one's parameter.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Place<'q> {
    at: usize,
    part: Part,
    request: PhantomData<&'q ()>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Part {
    Value,
    Config,
    Step,
}

fn place<'q, T>(value: &'q T, part: Part) -> Place<'q> {
    Place { at: std::ptr::from_ref(value).addr(), part, request: PhantomData }
}

impl<'q> Writer<'_, 'q> {
    fn param(&mut self, value: impl Into<Text>, type_oid: u32) -> String {
        self.params.push(Param { value: value.into(), type_oid });
        format!("${}", self.params.len())
    }

    /// The parameter of a value from the request, written once however often it is used.
    fn param_at(&mut self, at: Place<'q>, value: impl FnOnce() -> String, type_oid: u32) -> String {
        if let Some(p) = self.placed.get(&at) {
            return p.clone();
        }
        let p = self.param(value(), type_oid);
        self.placed.insert(at, p.clone());
        p
    }

    fn alias(&mut self, prefix: &str) -> String {
        self.aliases += 1;
        format!("{prefix}{}", self.aliases)
    }

    fn table(&self, id: RelationId) -> String {
        let r = self.schema.relation(id);
        format!("{}.{}", ident(&r.schema), ident(&r.name))
    }

    /// Counts one condition or `EXISTS`, before it is written.
    fn spend(&mut self) -> Result<(), PlanError> {
        self.conditions += 1;
        if self.conditions > self.limits.max_conditions {
            return Err(too_many("conditions", self.limits.max_conditions));
        }
        Ok(())
    }

    fn statement(&mut self, node: &Node<'q>, count: Count) -> Result<String, PlanError> {
        let t = self.alias("t");
        let table = self.source.clone().unwrap_or_else(|| self.table(node.rel));
        if let Some(key) = count_key(node) {
            let k = self.param(key, oid::TEXT);
            let w = self.conditions(node, &t, None)?;
            return Ok(format!(
                "SELECT NULL::pg_catalog.int8 AS total, \
                 (SELECT pg_catalog.json_build_object({k}, pg_catalog.count(*)) FROM {table} {t} WHERE {w}) AS j"
            ));
        }
        let a = self.alias("a");
        let mut row = Row::new(&a);
        let mut joins = String::new();
        let json = self.row_json(node, &mut row, &mut joins, self.limits.answer_bytes)?;
        let w = self.conditions(node, &t, None)?;
        let order = self.order(node, &t)?;
        let cut = self.limit_offset(node)?;
        let rows = format!(
            "{json} AS j FROM (SELECT {} FROM {table} {t} WHERE {w}{order}{cut}) {a}{joins}",
            row.projection(&t)
        );
        Ok(match count {
            Count::None => format!("SELECT NULL::pg_catalog.int8 AS total, {rows}"),
            // An empty page has a total too.
            Count::Exact => format!(
                "SELECT c.total, q.j FROM (SELECT (SELECT pg_catalog.count(*) FROM {table} {t} WHERE {w}) AS total) c \
                 LEFT JOIN LATERAL (SELECT {rows}) q ON true"
            ),
        })
    }

    /// The JSON of one row of `node`, read from `row`, behind the check of its stored size; the
    /// lateral joins it needs go to `joins`.
    ///
    /// Where the keys are the columns' own names, each once and nothing beside them, the page's row is
    /// the object: an answer of 100 rows costs Postgres 10 to 20 % less with `row_to_json` than with
    /// `json_build_object`, which looks up the type of every key and value of every row. Those names
    /// are the schema cache's, not the request's.
    fn row_json(&mut self, node: &Node<'q>, row: &mut Row, joins: &mut String, cap: u64) -> Result<String, PlanError> {
        let own = |i: &Item<'_>| matches!(i, Item::Column { key, name, json: [], cast: None, .. } if key == name);
        if !node.items.is_empty() && node.items.iter().all(own) {
            let mut sizes = Vec::new();
            for item in &node.items {
                if let Item::Column { name, size, .. } = item {
                    let raw = row.col(name);
                    sizes.extend(size.map(|f| stored_size(f, &raw)));
                }
            }
            // One column for each key: none was asked for twice.
            if row.columns.len() == node.items.len() {
                return Ok(checked(format!("pg_catalog.row_to_json({})", row.alias), &sizes, cap));
            }
        }
        let obj = self.row_object(node, row, joins)?;
        Ok(checked(object(&obj.pairs), &obj.sizes, cap))
    }

    /// The JSON of a node's items read from `row`; the lateral joins they need go to `joins`.
    fn row_object(&mut self, node: &Node<'q>, row: &mut Row, joins: &mut String) -> Result<Object, PlanError> {
        let mut out = Object { pairs: Vec::with_capacity(node.items.len()), sizes: Vec::new() };
        for item in &node.items {
            match item {
                Item::Column { key, name, type_oid, json, cast, size } => {
                    let raw = row.col(name);
                    if json.is_empty()
                        && let Some(f) = size
                    {
                        out.sizes.push(stored_size(f, &raw));
                    }
                    let mut value = self.field(raw, *type_oid, json);
                    if let Some(t) = cast {
                        value = format!("CAST({value} AS {t})");
                    }
                    out.pairs.push((self.param(key.clone(), oid::TEXT), value));
                }
                Item::Count { .. } => {
                    return Err(refuse(
                        400,
                        "42803",
                        "count in a select must stand alone: it is an aggregate".to_owned(),
                    ));
                }
                Item::Embed(e) if selects_nothing(&e.node) => {}
                Item::Embed(e) => {
                    let alias = self.alias("e");
                    if e.spread {
                        let (sql, keys, sized) = self.spread(e, row)?;
                        let _ = write!(joins, " LEFT JOIN LATERAL ({sql}) {alias} ON true");
                        for (i, k) in keys.into_iter().enumerate() {
                            out.pairs.push((k, format!("{alias}.s{}", i + 1)));
                        }
                        if sized {
                            out.sizes.push(format!("COALESCE({alias}.z, 0)"));
                        }
                    } else {
                        let sql = self.embed(e, row)?;
                        let _ = write!(joins, " LEFT JOIN LATERAL ({sql}) {alias} ON true");
                        let value = if e.link.many() && count_key(&e.node).is_none() {
                            format!("COALESCE({alias}.j, '[]'::pg_catalog.json)")
                        } else {
                            format!("{alias}.j")
                        };
                        out.pairs.push((self.param(e.key.clone(), oid::TEXT), value));
                    }
                }
            }
        }
        Ok(out)
    }

    /// The lateral subquery of an embed, answering `j`: an array (to-many), an object (to-one), or
    /// the count of all rows that match.
    fn embed(&mut self, e: &Embed<'q>, parent: &mut Row) -> Result<String, PlanError> {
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
        let mut row = Row::new(&a);
        let mut joins = String::new();
        let cap = self.limits.embed_bytes;
        let json = self.row_json(&e.node, &mut row, &mut joins, cap)?;
        let many = e.link.many();
        let page = self.page(&e.node, &row, &t, join, !many)?;
        let rows = format!("SELECT {json} AS j FROM ({page}) {a}{joins}");
        if !many {
            return Ok(rows);
        }
        Ok(format!(
            "SELECT pg_catalog.json_agg(CASE WHEN x.s > {cap} THEN {EMBED_TOO_LARGE} ELSE x.j END) AS j \
             FROM (SELECT y.j, pg_catalog.sum(pg_catalog.pg_column_size(y.j)) OVER (ROWS UNBOUNDED PRECEDING) AS s \
             FROM ({rows}) y) x"
        ))
    }

    /// The lateral subquery of a spread (to-one): its values as columns `s1…`, their keys, and
    /// whether it also answers `z`, the stored size of its values.
    fn spread(&mut self, e: &Embed<'q>, parent: &mut Row) -> Result<(String, Vec<String>, bool), PlanError> {
        if count_key(&e.node).is_some() {
            return Err(refuse(400, "42803", format!("count cannot be spread from '{}'", e.key)));
        }
        let t = self.alias("t");
        let join = self.join(&e.link, &mut Parent::Row(parent), &t);
        let a = self.alias("a");
        let mut row = Row::new(&a);
        let mut joins = String::new();
        let obj = self.row_object(&e.node, &mut row, &mut joins)?;
        let page = self.page(&e.node, &row, &t, join, true)?;
        let mut columns: Vec<String> =
            obj.pairs.iter().enumerate().map(|(i, (_, v))| format!("{v} AS s{}", i + 1)).collect();
        let sum = size_sum(&obj.sizes);
        if let Some(sum) = &sum {
            columns.push(format!("{sum} AS z"));
        }
        let keys = obj.pairs.into_iter().map(|(k, _)| k).collect();
        Ok((format!("SELECT {} FROM ({page}) {a}{joins}", columns.join(", ")), keys, sum.is_some()))
    }

    /// `SELECT <columns> FROM <table> t WHERE <join and conditions> ORDER BY … LIMIT …`
    fn page(&mut self, node: &Node<'q>, row: &Row, t: &str, join: String, one: bool) -> Result<String, PlanError> {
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
    /// table alias `t`. Counted before it is written: each one repeats the embed's conditions.
    fn exists(&mut self, e: &Embed<'q>, t: &str) -> Result<String, PlanError> {
        self.spend()?;
        let x = self.alias("x");
        let join = self.join(&e.link, &mut Parent::Table(t), &x);
        let w = self.conditions(&e.node, &x, Some(join))?;
        Ok(format!("EXISTS (SELECT 1 FROM {} {x} WHERE {w})", self.table(e.node.rel)))
    }

    /// The WHERE of a node on table alias `t`: the join, its filters, its inner embeds.
    fn conditions(&mut self, node: &Node<'q>, t: &str, join: Option<String>) -> Result<String, PlanError> {
        let mut parts: Vec<String> = join.into_iter().collect();
        for &c in &node.conditions {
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

    fn condition(&mut self, node: &Node<'q>, c: &'q Condition, t: &str) -> Result<String, PlanError> {
        self.spend()?;
        match c {
            Condition::Logic { negate, all, items } => {
                let parts = items.iter().map(|i| self.condition(node, i, t)).collect::<Result<Vec<_>, _>>()?;
                let joined = parts.join(if *all { " AND " } else { " OR " });
                Ok(if *negate { format!("NOT ({joined})") } else { format!("({joined})") })
            }
            Condition::Filter { field, negate, op, operand } => {
                let schema = self.schema;
                let relation = schema.relation(node.rel);
                let Some(column) = relation.column(&field.name) else {
                    // `posts=is.null` / `posts=not.is.null`: rows without / with embedded rows. The
                    // sign is worked out first: Postgres makes `EXISTS` and `NOT EXISTS` a semi- or
                    // anti-join before it simplifies `NOT NOT`, which would stay a subplan per row.
                    return match (embed_of(node, &field.name), operand) {
                        (Some(e), Operand::Is(v @ (IsValue::Null | IsValue::NotNull))) if field.json.is_empty() => {
                            let present = (*v == IsValue::NotNull) != *negate;
                            let exists = self.exists(e, t)?;
                            Ok(if present { exists } else { format!("NOT {exists}") })
                        }
                        _ => Err(no_column(&relation.name, &field.name)),
                    };
                };
                let sql = self.filter(t, column, field, *op, operand);
                Ok(if *negate { format!("NOT ({sql})") } else { sql })
            }
        }
    }

    fn filter(&mut self, t: &str, column: &Column, field: &'q Field, op: Op, operand: &'q Operand) -> String {
        let target = self.field(format!("{t}.{}", ident(&column.name)), column.type_oid, &field.json);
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
                let p = self.param_at(place(operand, Part::Value), || array_literal(items), array_type);
                format!("{target} = ANY ({p})")
            }
            Operand::Quantified { all, text } => {
                let type_oid = if text_op { oid::TEXT_ARRAY } else { array_type };
                let p = self.param_at(place(operand, Part::Value), || like_pattern(op, text), type_oid);
                format!("{target} {} {} ({p})", sql_op(op), if *all { "ALL" } else { "ANY" })
            }
            Operand::Search { config, text } => {
                let function = match op {
                    Op::Plfts => "plainto_tsquery",
                    Op::Phfts => "phraseto_tsquery",
                    Op::Wfts => "websearch_to_tsquery",
                    _ => "to_tsquery",
                };
                let config =
                    config.as_ref().map(|c| self.param_at(place(operand, Part::Config), || c.clone(), oid::REGCONFIG));
                let v = self.param_at(place(operand, Part::Value), || text.clone(), oid::TEXT);
                let args = |x: &str| match &config {
                    Some(c) => format!("{c}, {x}"),
                    None => x.to_owned(),
                };
                // The filter's configuration on both sides: `text @@ tsquery` would take the
                // default one on the left, and `jsonb @@ tsquery` does not exist.
                let left = if field.json.is_empty() && column.type_oid == oid::TSVECTOR {
                    target
                } else {
                    format!("pg_catalog.to_tsvector({})", args(&target))
                };
                format!("{left} @@ pg_catalog.{function}({})", args(&v))
            }
            Operand::Value(v) => {
                let type_oid = if text_op { oid::TEXT } else { value_type };
                let p = self.param_at(place(operand, Part::Value), || like_pattern(op, v), type_oid);
                if op == Op::IsDistinct {
                    format!("{target} IS DISTINCT FROM {p}")
                } else {
                    format!("{target} {} {p}", sql_op(op))
                }
            }
        }
    }

    /// A column and its JSON path. A column that is neither `json` nor `jsonb` goes through
    /// `to_jsonb`, so composite and array columns take paths too; JSON columns stay bare (indexes).
    fn field(&mut self, base: String, type_oid: u32, json: &'q [JsonStep]) -> String {
        if json.is_empty() {
            return base;
        }
        let mut expr =
            if matches!(type_oid, oid::JSON | oid::JSONB) { base } else { format!("pg_catalog.to_jsonb({base})") };
        for step in json {
            let key = match &step.key {
                JsonKey::Name(k) => self.param_at(place(step, Part::Step), || k.clone(), oid::TEXT),
                JsonKey::Index(i) => self.param_at(place(step, Part::Step), || i.to_string(), oid::INT4),
            };
            let arrow = if step.text { "->>" } else { "->" };
            expr = format!("({expr}{arrow}{key})");
        }
        expr
    }

    fn order(&mut self, node: &Node<'q>, t: &str) -> Result<String, PlanError> {
        let Some(terms) = node.order else { return Ok(String::new()) };
        let schema = self.schema;
        let relation = schema.relation(node.rel);
        let mut parts = Vec::new();
        for term in terms {
            let expr = match &term.relation {
                None => {
                    let column =
                        relation.column(&term.field.name).ok_or_else(|| no_column(&relation.name, &term.field.name))?;
                    self.field(format!("{t}.{}", ident(&column.name)), column.type_oid, &term.field.json)
                }
                Some(r) => {
                    let Some(e) = embed_of(node, r).filter(|e| !e.link.many() && !e.spread) else {
                        return Err(PlanError {
                            status: 400,
                            code: "PGRST118",
                            message: format!("A related order on '{r}' is not possible"),
                            details: Some(serde_json::Value::String(format!(
                                "'{}' and '{r}' do not form a many-to-one or one-to-one relationship in this request",
                                relation.name
                            ))),
                            hint: None,
                        });
                    };
                    let child = schema.relation(e.node.rel);
                    let column =
                        child.column(&term.field.name).ok_or_else(|| no_column(&child.name, &term.field.name))?;
                    let o = self.alias("o");
                    let value = self.field(format!("{o}.{}", ident(&column.name)), column.type_oid, &term.field.json);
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

    /// `LIMIT` inline (few values, and Postgres plans with it); `OFFSET` a parameter, so the pages
    /// of a pager share one statement.
    fn limit_offset(&mut self, node: &Node<'q>) -> Result<String, PlanError> {
        self.cut(node.limit, node.offset)
    }

    fn cut(&mut self, limit: Option<u64>, offset: Option<u64>) -> Result<String, PlanError> {
        let limit = limit.map_or(self.limits.max_rows, |l| l.min(self.limits.max_rows));
        let offset = offset.unwrap_or(0);
        if self.role != Role::Service && offset > self.limits.max_offset {
            return Err(refuse(416, "PGRST103", format!("offset is at most {}", self.limits.max_offset)));
        }
        if offset == 0 {
            return Ok(format!(" LIMIT {limit}"));
        }
        let p = self.param(offset.to_string(), oid::INT8);
        Ok(format!(" LIMIT {limit} OFFSET {p}"))
    }
}

mod rows;
pub use rows::Expected;
mod write;
pub use write::{BODY_MAX, Body, Conflict, Write, WriteKind, plan_write, read_body};
mod rpc;
pub use rpc::{ArgValue, Call, Called, Shape, body_args, no_function, plan_call};

#[cfg(test)]
mod tests;
