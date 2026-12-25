//! `rpc` (`docs/data-api.md` sections 2 and 5): a function switched on for the role, called by name
//! with named arguments, as PostgREST 14.18 calls it.
//!
//! - The function is chosen among those of its name by the argument names given: each given name
//!   is one of its arguments, and every argument without a default is given. A function with one
//!   unnamed `json`/`jsonb` argument takes the whole body.
//! - Each value is a parameter of the argument's own type (Postgres reads the text as that type),
//!   so no type name and no byte of the request is written into the SQL; a null is `NULL`. A value of a
//!   JSON body is passed on as it was written there ([`arg_text`]).
//! - Rows (`SETOF` a table, `TABLE`, `OUT` arguments, a composite type) are read with the read
//!   planner from the call, with `select`, filters, order and limit; a set of values has limit and
//!   offset; a value or nothing is the answer itself.
//! - A function that may write is called once, however its rows are counted.

use bytes::Bytes;

use super::write::refused;
use super::*;
use crate::body::{self, Refused};
use crate::schema::{Arg, Function, Returns};

/// The value of a named argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgValue {
    Null,
    /// As given in a query string: Postgres reads it as the argument's type.
    Text(String),
    /// Given more than once in a query string: the elements of an array.
    Many(Vec<String>),
    /// A value of a JSON body, as it was written there.
    Json(Bytes),
}

pub struct Call<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    /// Arguments by name.
    pub args: &'a [(String, ArgValue)],
    /// The body as it came, for a function with one unnamed `json`/`jsonb` argument; with
    /// `single_object` (`Prefer: params=single-object`) also for a named one.
    pub body: Option<&'a Bytes>,
    /// How many objects of arguments the body has: `args` are those of the first.
    pub objects: usize,
    pub single_object: bool,
    /// A POST: a JSON body may be the one argument (said so when no function is found).
    pub post: bool,
    pub query: &'a Query,
    pub count: Count,
    pub role: Role,
    /// Looked at in the statement where the call may write, which then changes nothing.
    pub expected: Expected,
}

/// What the answer is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Nothing (`void`).
    Void,
    /// One value or one row: the answer is that value, not an array.
    One,
    /// The rows (or values) as an array.
    Many,
}

#[derive(Debug)]
pub struct Called {
    pub plan: Plan,
    pub shape: Shape,
    /// `VOLATILE`: it may write.
    pub volatile: bool,
    /// The function's own `statement_timeout` ([`Function::timeout_ms`]).
    pub timeout_ms: Option<u64>,
}

/// The arguments of a JSON body, and how many objects of them there are ([`body::arguments`]).
pub fn body_args(json: &Bytes) -> Result<(Vec<(String, ArgValue)>, usize), PlanError> {
    let (named, objects) = body::arguments(json).map_err(refused)?;
    let value = |v: Bytes| if v == "null" { ArgValue::Null } else { ArgValue::Json(v) };
    Ok((named.into_iter().map(|(k, v)| (k, value(v))).collect(), objects))
}

fn is_json(type_oid: u32) -> bool {
    type_oid == oid::JSON || type_oid == oid::JSONB
}

pub fn plan_call(schema: &Schema, call: &Call<'_>, limits: &PlanLimits) -> Result<Called, PlanError> {
    let (f, single) = choose(schema, call)?;
    // PostgREST calls the function with the first object and drops the others without a word.
    if !single && call.objects > 1 {
        return Err(PlanError {
            status: 400,
            code: "PGRST102",
            message: "A function takes one object of arguments, not a list of them".to_owned(),
            details: None,
            hint: None,
        });
    }
    if call.expected.at_most.is_some() && !f.set {
        let message = "Function must return SETOF or TABLE when max-affected preference is used with handling=strict";
        return Err(refuse(400, "PGRST128", message.to_owned()));
    }
    let mut w = Writer {
        schema,
        limits,
        role: call.role,
        params: Vec::new(),
        aliases: 0,
        conditions: 0,
        placed: HashMap::new(),
        source: None,
    };
    let args = if single {
        let whole = call.body.map_or_else(|| Text::from("{}"), |b| Text::Body(b.clone()));
        let p = w.param(whole, f.args.first().map_or(oid::JSON, |a| a.type_oid));
        if f.args.first().is_some_and(|a| !a.name.is_empty()) {
            format!("{} := {p}", ident(&f.args[0].name))
        } else {
            p
        }
    } else {
        let mut parts = Vec::with_capacity(call.args.len());
        for (key, value) in call.args {
            let Some(arg) = f.args.iter().find(|a| a.name == *key) else { continue };
            let value = match value {
                ArgValue::Null => "NULL".to_owned(),
                ArgValue::Text(text) => w.param(text.clone(), arg.type_oid),
                ArgValue::Many(items) => w.param(array_literal(items), arg.type_oid),
                ArgValue::Json(json) => w.param(arg_text(json, arg).map_err(refused)?, arg.type_oid),
            };
            parts.push(format!("{} := {value}", ident(&arg.name)));
        }
        parts.join(", ")
    };
    let call_sql = format!("{}.{}({args})", ident(&f.schema), ident(&f.name));
    // The number of values or rows of a function that gives one.
    let one = if call.count == Count::Exact { "1::pg_catalog.int8" } else { "NULL::pg_catalog.int8" };
    let (sql, shape) = match &f.returns {
        // Referenced, so that the planner keeps the call.
        Returns::Void => (
            format!("SELECT {one} AS total, CASE WHEN {call_sql} IS NULL THEN NULL::pg_catalog.json END AS j"),
            Shape::Void,
        ),
        Returns::Scalar { .. } if !f.set => (
            format!("SELECT {one} AS total, COALESCE(pg_catalog.to_json({call_sql}), 'null'::pg_catalog.json) AS j"),
            Shape::One,
        ),
        Returns::Scalar { .. } => {
            let top =
                |list: &[crate::parse::Scoped<u64>]| list.iter().rev().find(|s| s.path.is_empty()).map(|s| s.value);
            let cut = w.cut(top(&call.query.limit), top(&call.query.offset))?;
            // `s.*` is the value, or the whole row where the type is a domain over one: `s` alone could be a
            // column of that row.
            let sql = match call.count {
                Count::None => format!(
                    "SELECT NULL::pg_catalog.int8 AS total, \
                     COALESCE(pg_catalog.to_json(s.*), 'null'::pg_catalog.json) AS j FROM {call_sql} s{cut}"
                ),
                Count::Exact => format!(
                    "WITH s AS MATERIALIZED (SELECT pg_catalog.to_json(f.*) AS j FROM {call_sql} f) \
                     SELECT c.total, q.j FROM (SELECT pg_catalog.count(*) AS total FROM s) c \
                     LEFT JOIN LATERAL (SELECT COALESCE(s.j, 'null'::pg_catalog.json) AS j FROM s{cut}) q ON true"
                ),
            };
            (sql, Shape::Many)
        }
        Returns::Rows { relation } => {
            let mut counts = Counts { limits, values: 0, embeds: 0 };
            let mut node = build(schema, *relation, &call.query.select, &mut counts)?;
            attach(&mut node, call.query)?;
            let once = f.volatile && call.count == Count::Exact;
            w.source = Some(if once { "s".to_owned() } else { call_sql.clone() });
            let mut sql = w.statement(&node, call.count)?;
            if once {
                sql = format!("WITH s AS MATERIALIZED (SELECT * FROM {call_sql}) {sql}");
            }
            (sql, if f.set { Shape::Many } else { Shape::One })
        }
    };
    let guard = if shape == Shape::Many && call.post && f.volatile {
        w.unless(call.expected, "pg_catalog.count(q.j) AS n FROM q")
    } else {
        String::new()
    };
    let sql = if guard.is_empty() {
        sql
    } else {
        format!("WITH q AS MATERIALIZED ({sql}) {guard}SELECT q.total, q.j FROM q")
    };
    Ok(Called { plan: finished(sql, w.params, limits)?, shape, volatile: f.volatile, timeout_ms: f.timeout_ms })
}

/// The most arguments that a message names: no function of Postgres has more.
const NAMED_MAX: usize = 100;

/// The refusal of a call that no function of the schema cache takes, in PostgREST's words; `keys`: the
/// arguments given. `None`: no function has the name, so the body that has them was not read.
pub fn no_function(schema: &str, name: &str, keys: Option<&[&str]>, post: bool) -> PlanError {
    let qualified = format!("{schema}.{}", short(name));
    let list = |keys: &[&str]| {
        let more = if keys.len() > NAMED_MAX { ", \u{2026}" } else { "" };
        keys.iter().take(NAMED_MAX).map(|k| short(k)).collect::<Vec<_>>().join(", ") + more
    };
    let (named, searched) = match keys {
        None => (String::new(), String::new()),
        Some([]) => (" without parameters".to_owned(), " without parameters".to_owned()),
        Some([one]) => (format!("({})", short(one)), format!(" with parameter {}", short(one))),
        Some(many) => (format!("({})", list(many)), format!(" with parameters {}", list(many))),
    };
    let single = if post && keys.is_some() { " or with a single unnamed json/jsonb parameter" } else { "" };
    let details = format!(
        "Searched for the function {qualified}{searched}{single}, but no matches were found in the schema cache."
    );
    PlanError {
        status: 404,
        code: "PGRST202",
        message: format!("Could not find the function {qualified}{named} in the schema cache"),
        details: Some(serde_json::Value::String(details)),
        hint: None,
    }
}

/// The function a call names, and whether it takes the whole body.
fn choose<'s>(schema: &'s Schema, call: &Call<'_>) -> Result<(&'s Function, bool), PlanError> {
    let candidates: Vec<&Function> = schema.functions(call.schema, call.name).collect();
    let mut keys: Vec<&str> = call.args.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    let named = |f: &Function| {
        let required = f.args.len().saturating_sub(f.defaults);
        keys.iter().all(|k| f.args.iter().any(|a| a.name == *k))
            && f.args[..required].iter().all(|a| keys.contains(&a.name.as_str()))
    };
    let single = |f: &Function| {
        call.body.is_some()
            && f.args.len() == 1
            && is_json(f.args[0].type_oid)
            && (call.single_object || f.args[0].name.is_empty())
    };
    let mut found: Vec<(&Function, bool)> = Vec::new();
    if !call.single_object {
        found.extend(candidates.iter().copied().filter(|f| named(f)).map(|f| (f, false)));
    }
    if found.is_empty() {
        found.extend(candidates.iter().copied().filter(|f| single(f)).map(|f| (f, true)));
    }
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(no_function(call.schema, call.name, Some(&keys), call.post)),
        several => {
            let names: Vec<String> = several
                .iter()
                .map(|(f, _)| {
                    let args: Vec<&str> = f.args.iter().map(|a| a.name.as_str()).collect();
                    format!("{}.{}({})", f.schema, f.name, args.join(", "))
                })
                .collect();
            Err(PlanError {
                status: 300,
                code: "PGRST203",
                message: format!("Could not choose the best candidate function between: {}", names.join(", ")),
                details: None,
                hint: Some(
                    "Try renaming the parameters or the function itself in the database so function overloading \
                     can be resolved"
                        .to_owned(),
                ),
            })
        }
    }
}

/// A JSON value as the text Postgres reads for an argument: as it was written, but a string is its text,
/// and a list for an argument that is an array is an array literal. (A list for any other type is its JSON,
/// as PostgREST passes it on: `[1,2,3]` is also how a `vector` is written.)
fn arg_text(json: &Bytes, arg: &Arg) -> Result<Text, Refused> {
    match json.first() {
        _ if is_json(arg.type_oid) => Ok(Text::Body(json.clone())),
        Some(b'"') => body::string(json),
        Some(b'[') if arg.array => {
            let text = std::str::from_utf8(json).map_err(|_| Refused::Invalid)?;
            let of_json = arg.type_oid == oid::JSON_ARRAY || arg.type_oid == oid::JSONB_ARRAY;
            body::array_literal(text, of_json).map(Text::Own)
        }
        _ => Ok(Text::Body(json.clone())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::parse::{Limits, parse_query};
    use crate::schema::{Arg, Column, Relation};

    fn schema() -> Schema {
        let mut s = Schema::new();
        let int = |n: &str| Column { name: n.into(), type_oid: oid::INT4, array_oid: 1007, variable_length: false };
        let text = |n: &str| Column { name: n.into(), type_oid: oid::TEXT, array_oid: 1009, variable_length: true };
        let authors = s
            .add_relation(Relation {
                schema: "api".into(),
                name: "authors".into(),
                columns: vec![int("id"), text("name")],
                unique: vec![vec!["id".into()]],
            })
            .unwrap();
        let f = |name: &str, args: &[(&str, u32)], defaults, set, returns| Function {
            schema: "api".into(),
            name: name.into(),
            args: args
                .iter()
                .map(|(n, t)| Arg { name: (*n).into(), type_oid: *t, array: *t == oid::TEXT_ARRAY })
                .collect(),
            defaults,
            volatile: false,
            set,
            returns,
            timeout_ms: None,
        };
        s.add_function(f("add", &[("a", oid::INT4), ("b", oid::INT4)], 1, false, Returns::Scalar { type_oid: 23 }));
        s.add_function(f("authors_named", &[("q", oid::TEXT)], 0, true, Returns::Rows { relation: authors }));
        s.add_function(f("ping", &[], 0, false, Returns::Void));
        s.add_function(f("echo", &[("", oid::JSONB)], 0, false, Returns::Scalar { type_oid: oid::JSONB }));
        s.add_function(f("twice", &[("x", oid::INT4)], 0, false, Returns::Scalar { type_oid: 23 }));
        s.add_function(f("twice", &[("x", oid::TEXT)], 0, false, Returns::Scalar { type_oid: 25 }));
        s.add_function(f("tags", &[("t", oid::TEXT_ARRAY)], 0, false, Returns::Scalar { type_oid: 23 }));
        s
    }

    fn json(text: &'static str) -> ArgValue {
        ArgValue::Json(Bytes::from_static(text.as_bytes()))
    }

    fn call(name: &str, args: &[(&str, ArgValue)], body: Option<&'static str>, q: &str) -> Result<Called, PlanError> {
        let query = parse_query(q, &Limits::default()).unwrap();
        let body = body.map(|b| Bytes::from_static(b.as_bytes()));
        let args: Vec<(String, ArgValue)> = args.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
        let call = Call {
            schema: "api",
            name,
            args: &args,
            body: body.as_ref(),
            objects: 1,
            single_object: false,
            post: body.is_some(),
            query: &query,
            count: Count::None,
            role: Role::Anon,
            expected: Expected::default(),
        };
        plan_call(&schema(), &call, &PlanLimits::default())
    }

    #[test]
    fn arguments_are_parameters_of_their_own_types() {
        let c = call("add", &[("a", json("2"))], None, "").unwrap();
        assert_eq!(c.shape, Shape::One);
        assert!(c.plan.sql.contains("pg_catalog.to_json(\"api\".\"add\"(\"a\" := $1))"), "{}", c.plan.sql);
        assert_eq!(c.plan.params, [Param { value: "2".into(), type_oid: oid::INT4 }]);
        let c = call("add", &[("a", ArgValue::Text("1".into())), ("b", ArgValue::Null)], None, "").unwrap();
        assert!(c.plan.sql.contains("\"a\" := $1, \"b\" := NULL"), "{}", c.plan.sql);
        let c = call("tags", &[("t", json(r#"["a\"b", null, 1.10]"#))], None, "").unwrap();
        assert_eq!(c.plan.params[0].value, r#"{"a\"b",NULL,1.10}"#);
        let c = call("tags", &[("t", ArgValue::Many(vec!["a".into(), "NULL".into()]))], None, "").unwrap();
        assert_eq!(c.plan.params[0].value, r#"{"a","NULL"}"#);
        // A list is an array only for an argument that is one.
        let c = call("authors_named", &[("q", json("[1, 2]"))], None, "").unwrap();
        assert_eq!(c.plan.params[0].value, "[1, 2]");
        let c = call("authors_named", &[("q", json(r#""a\nb""#))], None, "").unwrap();
        assert_eq!(c.plan.params[0].value, "a\nb");
        let c = call("echo", &[], Some(r#"{"k":1}"#), "").unwrap();
        assert!(c.plan.sql.contains("\"api\".\"echo\"($1)"), "{}", c.plan.sql);
        assert_eq!(c.plan.params, [Param { value: r#"{"k":1}"#.into(), type_oid: oid::JSONB }]);
        assert_eq!(call("ping", &[], None, "").unwrap().shape, Shape::Void);
    }

    #[test]
    fn a_list_of_objects_is_one_argument_or_one_call() {
        let plan = |name: &str, body: &str| {
            let body = Bytes::copy_from_slice(body.as_bytes());
            let (args, objects) = body_args(&body).unwrap();
            let query = parse_query("", &Limits::default()).unwrap();
            let (count, role) = (Count::None, Role::Anon);
            let call = Call {
                schema: "api",
                name,
                args: &args,
                body: Some(&body),
                objects,
                single_object: false,
                post: true,
                query: &query,
                count,
                role,
                expected: Expected::default(),
            };
            plan_call(&schema(), &call, &PlanLimits::default())
        };
        let two = r#"[{"a":1},{"a":3}]"#;
        // The one unnamed argument is the whole list.
        assert_eq!(plan("echo", two).unwrap().plan.params, [Param { value: two.into(), type_oid: oid::JSONB }]);
        // Named arguments are those of one object; the second is not dropped in silence.
        assert_eq!(
            plan("add", r#"[{"a":1}]"#).unwrap().plan.params,
            [Param { value: "1".into(), type_oid: oid::INT4 }]
        );
        let refused = plan("add", two).unwrap_err();
        assert_eq!((refused.status, refused.code), (400, "PGRST102"));
        for uneven in [r#"[1]"#, r#"[{"a":1},{"b":1}]"#, r#"[{"a":1},{"a":1,"b":2}]"#, r#"[{"a":1},2]"#] {
            let e = body_args(&Bytes::copy_from_slice(uneven.as_bytes())).unwrap_err();
            assert_eq!((e.status, e.message.as_str()), (400, "All object keys must match"), "{uneven}");
        }
    }

    #[test]
    fn rows_are_read_like_a_table() {
        let c =
            call("authors_named", &[("q", ArgValue::Text("A".into()))], None, "select=name&id=gt.1&order=name&limit=2")
                .unwrap();
        assert_eq!(c.shape, Shape::Many);
        assert!(c.plan.sql.contains("FROM \"api\".\"authors_named\"(\"q\" := $1) t"), "{}", c.plan.sql);
        assert!(c.plan.sql.contains(" LIMIT 2"), "{}", c.plan.sql);
        assert!(!c.plan.sql.contains("'A'"), "no byte of the request in the SQL");
        // One that may write stands in the statement once, though its rows are counted beside the page.
        let mut s = schema();
        let relation = s.find("api", "authors").unwrap();
        s.add_function(Function {
            schema: "api".into(),
            name: "add_authors".into(),
            args: Vec::new(),
            defaults: 0,
            volatile: true,
            set: true,
            returns: Returns::Rows { relation },
            timeout_ms: Some(20_000),
        });
        let query = parse_query("select=id&limit=2", &Limits::default()).unwrap();
        let mut call = Call {
            schema: "api",
            name: "add_authors",
            args: &[],
            body: None,
            objects: 1,
            single_object: false,
            post: true,
            query: &query,
            count: Count::Exact,
            role: Role::Anon,
            expected: Expected::default(),
        };
        for one in [false, true] {
            call.expected.one = one;
            let sql = plan_call(&s, &call, &PlanLimits::default()).unwrap().plan.sql;
            assert_eq!(sql.matches("\"add_authors\"()").count(), 1, "{sql}");
            assert_eq!(sql.matches(" FROM s t1 ").count(), 2, "{sql}");
        }
        assert_eq!(plan_call(&s, &call, &PlanLimits::default()).unwrap().timeout_ms, Some(20_000), "its own limit");
    }

    #[test]
    fn a_call_names_one_function() {
        let e = call("add", &[("b", ArgValue::Text("1".into()))], None, "").unwrap_err();
        assert_eq!((e.status, e.code), (404, "PGRST202"));
        assert_eq!(e.message, "Could not find the function api.add(b) in the schema cache");
        let e = call("nope", &[], None, "").unwrap_err();
        assert_eq!(e.message, "Could not find the function api.nope without parameters in the schema cache");
        let e = call("nope", &[("a", ArgValue::Null), ("b", ArgValue::Null)], Some("{}"), "").unwrap_err();
        assert_eq!(
            e.details,
            Some(serde_json::Value::String(
                "Searched for the function api.nope with parameters a, b or with a single unnamed json/jsonb \
                 parameter, but no matches were found in the schema cache."
                    .into()
            ))
        );
        let e = call("twice", &[("x", ArgValue::Text("1".into()))], None, "").unwrap_err();
        assert_eq!((e.status, e.code), (300, "PGRST203"));
        // Names of any length and number make a short message.
        let long = "k".repeat(100_000);
        let e = call("add", &[(&long, ArgValue::Null)], Some("{}"), "").unwrap_err();
        assert!(e.message.len() < 256 && e.message.contains("kk\u{2026})"), "{}", e.message);
        let names: Vec<String> = (0..1000).map(|i| format!("k{i:04}")).collect();
        let many: Vec<(&str, ArgValue)> = names.iter().map(|n| (n.as_str(), ArgValue::Null)).collect();
        let e = call("add", &many, Some("{}"), "").unwrap_err();
        assert!(e.message.len() < 1024 && e.message.contains("k0099, \u{2026})"), "{}", e.message);
    }
}
