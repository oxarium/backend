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
//!   that `RETURNING` reads).
//! - An `update` or a `delete` without a filter is refused for visitors (`21000`, as the
//!   `safeupdate` extension answers); `limit` and `order` on them are refused, not ignored.

use super::*;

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
    pub json: String,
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
}

/// Bytes of a body at most (the HTTP route's own limit).
pub const BODY_MAX: usize = 1 << 20;

fn invalid_body(details: Option<String>) -> PlanError {
    PlanError {
        status: 400,
        code: "PGRST102",
        message: "Empty or invalid json".to_owned(),
        details: details.map(serde_json::Value::String),
        hint: None,
    }
}

/// Reads a body: one object, or an array of objects with the same keys (as PostgREST, unless
/// `columns` names them: then only those are read, and a missing one is null). `array_allowed`:
/// an update takes one object.
pub fn read_body(bytes: &[u8], columns: Option<&[String]>, array_allowed: bool) -> Result<Body, PlanError> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid_body(None))?;
    let keys_of = |o: &serde_json::Map<String, serde_json::Value>| o.keys().cloned().collect::<Vec<String>>();
    let (keys, array) = match &value {
        serde_json::Value::Object(o) => (keys_of(o), false),
        serde_json::Value::Array(items) if array_allowed => {
            let mut keys: Option<Vec<String>> = None;
            for item in items {
                let serde_json::Value::Object(o) = item else { return Err(invalid_body(None)) };
                match &keys {
                    None => keys = Some(keys_of(o)),
                    Some(first)
                        if columns.is_none()
                            && (first.len() != o.len() || !first.iter().all(|k| o.contains_key(k))) =>
                    {
                        return Err(PlanError {
                            status: 400,
                            code: "PGRST102",
                            message: "All object keys must match".to_owned(),
                            details: None,
                            hint: None,
                        });
                    }
                    Some(_) => {}
                }
            }
            (keys.unwrap_or_default(), true)
        }
        _ => return Err(invalid_body(None)),
    };
    let keys = match columns {
        Some(names) => names.to_vec(),
        None => keys,
    };
    let json = String::from_utf8(bytes.to_vec()).map_err(|_| invalid_body(None))?;
    Ok(Body { json, keys, array })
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
        placed: Vec::new(),
        source: None,
    };
    let sql = w.write_statement(&node, write)?;
    if w.params.len() > limits.max_values {
        return Err(too_many("parameters", limits.max_values));
    }
    Ok(Plan { sql, params: w.params })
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
                format!("Could not find the '{key}' column of '{}' in the schema cache", r.name),
            )),
        }
    }

    fn write_statement(&mut self, node: &Node<'q>, write: &Write<'_>) -> Result<String, PlanError> {
        let t = self.alias("t");
        let table = self.table(node.rel);
        let filtered = !node.conditions.is_empty() || node.items.iter().any(|i| matches!(i, Item::Embed(e) if e.inner));
        let action = match &write.kind {
            WriteKind::Insert { body, conflict } => {
                let columns: Vec<String> =
                    body.keys.iter().map(|k| self.written(node.rel, k)).collect::<Result<_, _>>()?;
                let p = self.param(body.json.clone(), oid::JSON);
                let x = self.alias("x");
                let read = if body.array { "json_populate_recordset" } else { "json_populate_record" };
                let list = if columns.is_empty() { String::new() } else { format!(" ({})", columns.join(", ")) };
                let values: Vec<String> = columns.iter().map(|c| format!("{x}.{c}")).collect();
                let mut sql = format!(
                    "INSERT INTO {table} AS {t}{list} SELECT {} FROM pg_catalog.{read}(NULL::{table}, {p}) {x}",
                    values.join(", ")
                );
                if let Some(conflict) = conflict {
                    sql.push_str(&self.on_conflict(node.rel, write.query, *conflict, &columns)?);
                }
                sql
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
                        return Err(invalid_body(None));
                    };
                    format!("UPDATE {table} AS {t} SET {first} = {t}.{first} WHERE false")
                } else {
                    let p = self.param(body.json.clone(), oid::JSON);
                    let x = self.alias("x");
                    let w = self.conditions(node, &t, None)?;
                    let sets: Vec<String> = columns.iter().map(|c| format!("{c} = {x}.{c}")).collect();
                    format!(
                        "UPDATE {table} AS {t} SET {} FROM pg_catalog.json_populate_record(NULL::{table}, {p}) {x} \
                         WHERE {w}",
                        sets.join(", ")
                    )
                }
            }
            WriteKind::Delete => {
                if write.role != Role::Service && !filtered {
                    return Err(refuse(400, "21000", "DELETE requires a WHERE clause".to_owned()));
                }
                let w = self.conditions(node, &t, None)?;
                format!("DELETE FROM {table} AS {t} WHERE {w}")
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
        if !write.representation {
            // Run to completion though nothing reads it; no RETURNING but an upsert's.
            if merges {
                return Ok(format!(
                    "WITH w AS ({action} RETURNING {inserted}) SELECT {total} AS total, NULL::pg_catalog.int8 AS n, \
                     NULL::pg_catalog.json AS j"
                ));
            }
            return Ok(format!(
                "WITH w AS ({action}) SELECT NULL::pg_catalog.int8 AS total, NULL::pg_catalog.int8 AS n, \
                 NULL::pg_catalog.json AS j WHERE false"
            ));
        }
        let a = self.alias("a");
        let mut row = Row::new(&a, true);
        let mut joins = String::new();
        let obj = self.row_object(node, &mut row, &mut joins)?;
        let json = checked(object(&obj.pairs), &obj.sizes, self.limits.answer_bytes);
        // Every column the caller may read, so that the order may name any of them.
        let mut returning: Vec<String> =
            self.schema.relation(node.rel).columns.iter().map(|c| format!("{t}.{}", ident(&c.name))).collect();
        if merges {
            returning.push(inserted);
        }
        let returning = if returning.is_empty() { "1 AS one".to_owned() } else { returning.join(", ") };
        let r = self.alias("t");
        let order = self.order(node, &r)?;
        Ok(format!(
            "WITH w AS ({action} RETURNING {returning}) \
             SELECT {total} AS total, q.n, q.j FROM (\
             SELECT {a}.n, {json} AS j FROM (SELECT p.*, pg_catalog.count(*) OVER () AS n FROM (SELECT {} FROM w {r}{order}) p) {a}{joins}\
             ) q",
            row.projection(&r)
        ))
    }

    fn on_conflict(
        &mut self,
        rel: RelationId,
        query: &Query,
        conflict: Conflict,
        columns: &[String],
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
