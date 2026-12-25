//! Writes (`docs/data-api.md` section 5): `insert`, bulk insert, `upsert`, `update` and `delete`, as
//! PostgREST 14.18 writes them.
//!
//! - The body is one `json` parameter; Postgres reads it into the table's row type
//!   (`json_populate_record[set]`), so no type name is written. The columns written are the keys of
//!   the body (or `columns`), each found in the schema cache: the SQL holds no byte of the body or
//!   of a key.
//! - `return=representation` reads the written rows back with the read planner, from `RETURNING`
//!   of the columns it needs (only those the caller may read, so `RETURNING` needs no privilege the
//!   caller lacks). Without it nothing is returned: no `RETURNING`, so a table that a visitor may
//!   insert into but not read takes the insert (Postgres applies the `SELECT` policies to rows
//!   that `RETURNING` reads), and the statement's command tag has the number of rows. Where the
//!   statement must know the number itself it returns `1` for each, which reads nothing of them.
//! - `missing=default`: the objects are grouped by the keys they have, an `INSERT` a group, each
//!   writing only its keys, so that Postgres gives the others their defaults. The rows come back
//!   group by group.
//! - An `update` or a `delete` without a filter is refused for visitors (`21000`, as the
//!   `safeupdate` extension answers); `limit` and `order` on them are refused, not ignored.

use bytes::Bytes;

use super::*;
use crate::body::{self, Group, KEYS_MAX, Refused, SETS_MAX};

/// What a write does.
pub enum WriteKind<'a> {
    Insert { body: &'a Body, conflict: Option<Conflict> },
    Update { body: &'a Body },
    Delete,
}

/// `Prefer: resolution=…` with `on_conflict` (the first unique key, the primary key first, when
/// it is not given).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    Merge,
    Ignore,
}

/// The request body of an insert or update, read for its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    /// The body as it came; sent as a parameter.
    pub json: Bytes,
    /// The keys written, sorted (the statement's text does not follow the order of the body).
    pub keys: Vec<String>,
    /// An array of objects (else one object).
    pub array: bool,
}

pub struct Write<'a> {
    pub schema: &'a str,
    pub relation: &'a str,
    pub query: &'a Query,
    pub role: Role,
    pub kind: WriteKind<'a>,
    /// `Prefer: return=representation`.
    pub representation: bool,
    /// `Prefer: missing=default`: with `columns`, a key an object lacks takes the column's default,
    /// not null.
    pub missing_default: bool,
    /// `Prefer: count=exact`: the answer says how many rows were written.
    pub count: bool,
    pub expected: Expected,
}

/// The number of rows written.
const COUNT_W: &str = "pg_catalog.count(*) AS n FROM w";

/// Bytes of a body at most (the HTTP route's own limit).
pub const BODY_MAX: usize = 1 << 20;

/// Why a body is refused, in PostgREST's words where it has them.
pub(super) fn refused(why: Refused) -> PlanError {
    let message = match why {
        Refused::Invalid => "Empty or invalid json".to_owned(),
        Refused::Uneven => "All object keys must match".to_owned(),
        Refused::TooManyKeys => format!("An object has at most {KEYS_MAX} keys, as a row has columns"),
        Refused::TooManySets => format!(
            "The objects have more than {SETS_MAX} different sets of keys: with missing=default send those with the \
             same keys together"
        ),
    };
    refuse(400, "PGRST102", message)
}

/// Reads a body: one object, or an array of objects with the same keys (as PostgREST, unless
/// `columns` names them: then only those are read, and a missing one is null). `array_allowed`:
/// an update takes one object.
pub fn read_body(json: &Bytes, columns: Option<&[String]>, array_allowed: bool) -> Result<Body, PlanError> {
    let text = std::str::from_utf8(json).map_err(|_| refused(Refused::Invalid))?;
    let (mut keys, array) = body::objects(text, columns.is_some()).map_err(refused)?;
    if array && !array_allowed {
        return Err(refused(Refused::Invalid));
    }
    if let Some(names) = columns {
        keys = names.to_vec();
        keys.sort_unstable();
        keys.dedup();
    }
    Ok(Body { json: json.clone(), keys, array })
}

pub fn plan_write(schema: &Schema, write: &Write<'_>, limits: &PlanLimits) -> Result<Plan, PlanError> {
    let Some(root) = schema.find(write.schema, write.relation) else {
        return Err(refuse(
            404,
            "PGRST205",
            format!("Could not find the table '{}.{}' in the schema cache", write.schema, write.relation),
        ));
    };
    let mut counts = Counts { limits, values: 0, embeds: 0 };
    let mut node = build(schema, root, &write.query.select, &mut counts)?;
    attach(&mut node, write.query)?;
    if !matches!(write.kind, WriteKind::Insert { .. }) && (node.limit.is_some() || node.offset.is_some()) {
        return Err(refuse(400, "PGRST100", "limit and offset are not supported on an update or a delete".to_owned()));
    }
    let mut w = Writer {
        schema,
        limits,
        role: write.role,
        params: Vec::new(),
        aliases: 0,
        conditions: 0,
        placed: HashMap::new(),
        source: None,
    };
    let sql = w.write_statement(&node, write)?;
    finished(sql, w.params, limits)
}

impl<'q> Writer<'_, 'q> {
    /// The column of `rel` that a key names, or `PGRST204` as PostgREST answers.
    fn written(&self, rel: RelationId, key: &str) -> Result<String, PlanError> {
        let r = self.schema.relation(rel);
        match r.column(key) {
            Some(c) => Ok(ident(&c.name)),
            None => Err(refuse(
                400,
                "PGRST204",
                format!("Could not find the '{}' column of '{}' in the schema cache", short(key), r.name),
            )),
        }
    }

    fn write_statement(&mut self, node: &Node<'q>, write: &Write<'_>) -> Result<String, PlanError> {
        let t = self.alias("t");
        let table = self.table(node.rel);
        let filtered = !node.conditions.is_empty() || node.items.iter().any(|i| matches!(i, Item::Embed(e) if e.inner));
        let actions = match &write.kind {
            WriteKind::Insert { body, conflict } => {
                let names: Vec<String> =
                    body.keys.iter().map(|k| self.written(node.rel, k)).collect::<Result<_, _>>()?;
                let groups = if write.missing_default && write.query.columns.is_some() {
                    body::by_keys(&body.json, &body.keys).map_err(refused)?
                } else {
                    let json = Text::Body(body.json.clone());
                    vec![Group { columns: (0..names.len()).collect(), json, array: body.array }]
                };
                let mut actions = Vec::with_capacity(groups.len());
                let mut length = 0;
                for Group { columns, json, array } in groups {
                    let columns: Vec<&str> = columns.iter().map(|&i| names[i].as_str()).collect();
                    let p = self.param(json, oid::JSON);
                    let x = self.alias("x");
                    let read = if array { "json_populate_recordset" } else { "json_populate_record" };
                    let list = if columns.is_empty() { String::new() } else { format!(" ({})", columns.join(", ")) };
                    let values: Vec<String> = columns.iter().map(|c| format!("{x}.{c}")).collect();
                    let mut sql = format!(
                        "INSERT INTO {table} AS {t}{list} SELECT {} FROM pg_catalog.{read}(NULL::{table}, {p}) {x}",
                        values.join(", ")
                    );
                    if let Some(conflict) = conflict {
                        sql.push_str(&self.on_conflict(node.rel, write.query, *conflict, &columns)?);
                    }
                    length += sql.len();
                    if length > self.limits.max_sql {
                        return Err(too_long(self.limits.max_sql));
                    }
                    actions.push(sql);
                }
                actions
            }
            WriteKind::Update { body } => {
                if write.role != Role::Service && !filtered {
                    return Err(refuse(400, "21000", "UPDATE requires a WHERE clause".to_owned()));
                }
                let columns: Vec<String> =
                    body.keys.iter().map(|k| self.written(node.rel, k)).collect::<Result<_, _>>()?;
                if columns.is_empty() {
                    // Nothing to set (`{}`): a statement that touches no row.
                    let Some(first) = self.schema.relation(node.rel).columns.first().map(|c| ident(&c.name)) else {
                        return Err(refused(Refused::Invalid));
                    };
                    vec![format!("UPDATE {table} AS {t} SET {first} = {t}.{first} WHERE false")]
                } else {
                    let p = self.param(Text::Body(body.json.clone()), oid::JSON);
                    let x = self.alias("x");
                    let w = self.conditions(node, &t, None)?;
                    let sets: Vec<String> = columns.iter().map(|c| format!("{c} = {x}.{c}")).collect();
                    vec![format!(
                        "UPDATE {table} AS {t} SET {} FROM pg_catalog.json_populate_record(NULL::{table}, {p}) {x} \
                         WHERE {w}",
                        sets.join(", ")
                    )]
                }
            }
            WriteKind::Delete => {
                if write.role != Role::Service && !filtered {
                    return Err(refuse(400, "21000", "DELETE requires a WHERE clause".to_owned()));
                }
                let w = self.conditions(node, &t, None)?;
                vec![format!("DELETE FROM {table} AS {t} WHERE {w}")]
            }
        };
        // An upsert that merges tells how many rows it inserted (`total`): `201` when any, else `200`.
        // Its RETURNING changes no row level security: the SELECT policies apply to ON CONFLICT DO
        // UPDATE anyway.
        let merges = matches!(write.kind, WriteKind::Insert { conflict: Some(Conflict::Merge), .. });
        let inserted = format!("({t}.xmax::pg_catalog.text OPERATOR(pg_catalog.=) '0') AS inserted");
        let total = if merges {
            "(SELECT pg_catalog.count(*) FROM w WHERE w.inserted)".to_owned()
        } else {
            "NULL::pg_catalog.int8".to_owned()
        };
        if !write.representation && !merges && actions.len() == 1 && write.expected.is_any() {
            return Ok(actions.concat());
        }
        let guard = self.unless(write.expected, COUNT_W);
        if !write.representation {
            // Run to completion though nothing reads it; RETURNING only what is counted.
            let counts = write.count || !guard.is_empty();
            let counted = if merges { Some(inserted.as_str()) } else { counts.then_some("1 AS one") };
            let number = if counts {
                "pg_catalog.to_json((SELECT pg_catalog.count(*) FROM w))"
            } else {
                "NULL::pg_catalog.json"
            };
            let head = with_w(&actions, counted);
            return Ok(format!("{head} {guard}SELECT {total} AS total, {number} AS j"));
        }
        let a = self.alias("a");
        let mut row = Row::new(&a);
        let mut joins = String::new();
        let json = self.row_json(node, &mut row, &mut joins, self.limits.answer_bytes)?;
        // Every column the caller may read, so that the order may name any of them.
        let mut returning: Vec<String> =
            self.schema.relation(node.rel).columns.iter().map(|c| format!("{t}.{}", ident(&c.name))).collect();
        if merges {
            returning.push(inserted);
        }
        let returning = if returning.is_empty() { "1 AS one".to_owned() } else { returning.join(", ") };
        // Each statement repeats it.
        if returning.len() * actions.len() > self.limits.max_sql {
            return Err(too_long(self.limits.max_sql));
        }
        let r = self.alias("t");
        let order = self.order(node, &r)?;
        let head = with_w(&actions, Some(&returning));
        Ok(format!(
            "{head} {guard}SELECT {total} AS total, {json} AS j FROM (SELECT {} FROM w {r}{order}) {a}{joins}",
            row.projection(&r)
        ))
    }
}

/// `WITH w AS (…)` over the statements: one, or a `UNION ALL` of the rows they return.
fn with_w(actions: &[String], returning: Option<&str>) -> String {
    let back = returning.map(|r| format!(" RETURNING {r}")).unwrap_or_default();
    match actions {
        [one] => format!("WITH w AS ({one}{back})"),
        many => {
            let ctes: Vec<String> = many.iter().enumerate().map(|(i, a)| format!("w{i} AS ({a}{back})")).collect();
            if returning.is_none() {
                return format!("WITH {}", ctes.join(", "));
            }
            let all: Vec<String> = (0..many.len()).map(|i| format!("SELECT * FROM w{i}")).collect();
            format!("WITH {}, w AS ({})", ctes.join(", "), all.join(" UNION ALL "))
        }
    }
}

impl Writer<'_, '_> {
    fn on_conflict(
        &mut self,
        rel: RelationId,
        query: &Query,
        conflict: Conflict,
        columns: &[&str],
    ) -> Result<String, PlanError> {
        let r = self.schema.relation(rel);
        let target: Vec<String> = match &query.on_conflict {
            Some(names) => names.iter().map(|n| self.written(rel, n)).collect::<Result<_, _>>()?,
            None => match r.unique.first() {
                Some(key) => key.iter().map(|c| ident(c)).collect(),
                None => {
                    return Err(refuse(
                        400,
                        "PGRST100",
                        format!("'{}' has no unique key to merge on: name one with on_conflict", r.name),
                    ));
                }
            },
        };
        let target = target.join(", ");
        if conflict == Conflict::Ignore || columns.is_empty() {
            return Ok(format!(" ON CONFLICT ({target}) DO NOTHING"));
        }
        let sets: Vec<String> = columns.iter().map(|c| format!("{c} = EXCLUDED.{c}")).collect();
        Ok(format!(" ON CONFLICT ({target}) DO UPDATE SET {}", sets.join(", ")))
    }
}
