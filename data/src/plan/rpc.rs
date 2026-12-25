//! `rpc` (`docs/data-api.md` sections 2 and 5): a function switched on for the role, called by name
//! with named arguments, as PostgREST 14.18 calls it.
//!
//! - The function is chosen among those of its name by the argument names given: each given name
//!   is one of its arguments, and every argument without a default is given. A function with one
//!   unnamed `json`/`jsonb` argument takes the whole body.
//! - Each value is a parameter of the argument's own type (Postgres reads the text as that type),
//!   so no type name and no byte of the request is written into the SQL; a null is `NULL`.
//! - Rows (`SETOF` a table, `TABLE`, `OUT` arguments, a composite type) are read with the read
//!   planner from the call, with `select`, filters, order and limit; a value or nothing is the
//!   answer itself.

use super::*;
use crate::schema::{Function, Returns};

/// The value of a named argument.
#[derive(Clone, Debug, PartialEq)]
pub enum ArgValue {
    Null,
    /// As given in a query string: Postgres reads it as the argument's type.
    Text(String),
    /// A value of a JSON body.
    Json(serde_json::Value),
}

pub struct Call<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    /// Arguments by name.
    pub args: &'a [(String, ArgValue)],
    /// The body as it came, for a function with one unnamed `json`/`jsonb` argument; with
    /// `single_object` (`Prefer: params=single-object`) also for a named one.
    pub body: Option<&'a str>,
    /// How many objects of arguments the body has: `args` are those of the first.
    pub objects: usize,
    pub single_object: bool,
    /// A POST: a JSON body may be the one argument (said so when no function is found).
    pub post: bool,
    pub query: &'a Query,
    pub count: Count,
    pub role: Role,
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
}

/// The arguments of a JSON body, and how many objects of them there are: those of its object, or of the
/// first of a list. `None`: a list whose items are not objects with the same keys.
pub fn body_args(body: serde_json::Value) -> Option<(Vec<(String, ArgValue)>, usize)> {
    use serde_json::Value;
    let named = |o: serde_json::Map<String, Value>| {
        o.into_iter().map(|(k, v)| (k, if v.is_null() { ArgValue::Null } else { ArgValue::Json(v) })).collect()
    };
    match body {
        Value::Object(o) => Some((named(o), 1)),
        Value::Array(items) => {
            let count = items.len();
            let mut items = items.into_iter();
            let Some(first) = items.next() else { return Some((Vec::new(), 0)) };
            let Value::Object(first) = first else { return None };
            items
                .all(|i| {
                    i.as_object().is_some_and(|o| o.len() == first.len() && o.keys().all(|k| first.contains_key(k)))
                })
                .then(|| (named(first), count))
        }
        _ => Some((Vec::new(), 0)),
    }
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
    let mut w = Writer {
        schema,
        limits,
        role: call.role,
        params: Vec::new(),
        aliases: 0,
        conditions: 0,
        placed: Vec::new(),
        source: None,
    };
    let args = if single {
        let p = w.param(call.body.unwrap_or("{}"), f.args.first().map_or(oid::JSON, |a| a.type_oid));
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
                ArgValue::Json(json) => w.param(arg_text(json, arg.type_oid), arg.type_oid),
            };
            parts.push(format!("{} := {value}", ident(&arg.name)));
        }
        parts.join(", ")
    };
    let call_sql = format!("{}.{}({args})", ident(&f.schema), ident(&f.name));
    let (sql, shape) = match &f.returns {
        // Referenced, so that the planner keeps the call.
        Returns::Void => (
            format!(
                "SELECT NULL::pg_catalog.int8 AS total, NULL::pg_catalog.int8 AS n, \
                 CASE WHEN {call_sql} IS NULL THEN NULL::pg_catalog.json END AS j"
            ),
            Shape::Void,
        ),
        Returns::Scalar { .. } if !f.set => (
            format!(
                "SELECT NULL::pg_catalog.int8 AS total, 1::pg_catalog.int8 AS n, \
                 COALESCE(pg_catalog.to_json({call_sql}), 'null'::pg_catalog.json) AS j"
            ),
            Shape::One,
        ),
        Returns::Scalar { .. } => (
            format!(
                "SELECT NULL::pg_catalog.int8 AS total, pg_catalog.count(*) OVER () AS n, \
                 COALESCE(pg_catalog.to_json(v), 'null'::pg_catalog.json) AS j FROM {call_sql} v"
            ),
            Shape::Many,
        ),
        Returns::Rows { relation } => {
            let mut counts = Counts { limits, values: 0, embeds: 0 };
            let mut node = build(schema, *relation, &call.query.select, &mut counts)?;
            attach(&mut node, call.query)?;
            w.source = Some(call_sql);
            (w.statement(&node, call.count)?, if f.set { Shape::Many } else { Shape::One })
        }
    };
    if w.params.len() > limits.max_values {
        return Err(too_many("parameters", limits.max_values));
    }
    Ok(Called { plan: Plan { sql, params: w.params }, shape, volatile: f.volatile })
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
        [] => {
            // PostgREST 14.18's words.
            let qualified = format!("{}.{}", call.schema, call.name);
            let (named, searched) = match keys.as_slice() {
                [] => (" without parameters".to_owned(), " without parameters".to_owned()),
                [one] => (format!("({one})"), format!(" with parameter {one}")),
                many => (format!("({})", many.join(", ")), format!(" with parameters {}", many.join(", "))),
            };
            let single = if call.post { " or with a single unnamed json/jsonb parameter" } else { "" };
            Err(PlanError {
                status: 404,
                code: "PGRST202",
                message: format!("Could not find the function {qualified}{named} in the schema cache"),
                details: Some(serde_json::Value::String(format!(
                    "Searched for the function {qualified}{searched}{single}, but no matches were found in the schema \
                     cache."
                ))),
                hint: None,
            })
        }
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

/// A JSON value as the text Postgres reads for an argument of `type_oid`: JSON itself for a JSON
/// argument, a string as it is, an array as an array literal.
fn arg_text(value: &serde_json::Value, type_oid: u32) -> String {
    if is_json(type_oid) {
        return value.to_string();
    }
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(items) => array_literal(items),
        other => other.to_string(),
    }
}

/// `{1,"a b",NULL,{2,3}}`
fn array_literal(items: &[serde_json::Value]) -> String {
    let mut out = String::from("{");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match item {
            serde_json::Value::Null => out.push_str("NULL"),
            serde_json::Value::Array(inner) => out.push_str(&array_literal(inner)),
            serde_json::Value::Number(n) => out.push_str(&n.to_string()),
            serde_json::Value::Bool(b) => out.push_str(if *b { "t" } else { "f" }),
            serde_json::Value::String(s) => quote_element(&mut out, s),
            serde_json::Value::Object(_) => quote_element(&mut out, &item.to_string()),
        }
    }
    out.push('}');
    out
}

fn quote_element(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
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
            args: args.iter().map(|(n, t)| Arg { name: (*n).into(), type_oid: *t }).collect(),
            defaults,
            volatile: false,
            set,
            returns,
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

    fn call(name: &str, args: &[(&str, ArgValue)], body: Option<&str>, q: &str) -> Result<Called, PlanError> {
        let query = parse_query(q, &Limits::default()).unwrap();
        let args: Vec<(String, ArgValue)> = args.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
        let call = Call {
            schema: "api",
            name,
            args: &args,
            body,
            objects: 1,
            single_object: false,
            post: body.is_some(),
            query: &query,
            count: Count::None,
            role: Role::Anon,
        };
        plan_call(&schema(), &call, &PlanLimits::default())
    }

    #[test]
    fn arguments_are_parameters_of_their_own_types() {
        let c = call("add", &[("a", ArgValue::Json(serde_json::json!(2)))], None, "").unwrap();
        assert_eq!(c.shape, Shape::One);
        assert!(c.plan.sql.contains("pg_catalog.to_json(\"api\".\"add\"(\"a\" := $1))"), "{}", c.plan.sql);
        assert_eq!(c.plan.params, [Param { value: "2".into(), type_oid: oid::INT4 }]);
        let c = call("add", &[("a", ArgValue::Text("1".into())), ("b", ArgValue::Null)], None, "").unwrap();
        assert!(c.plan.sql.contains("\"a\" := $1, \"b\" := NULL"), "{}", c.plan.sql);
        let c = call("tags", &[("t", ArgValue::Json(serde_json::json!(["a\"b", null, 1])))], None, "").unwrap();
        assert_eq!(c.plan.params[0].value, r#"{"a\"b",NULL,1}"#);
        let c = call("echo", &[], Some(r#"{"k":1}"#), "").unwrap();
        assert!(c.plan.sql.contains("\"api\".\"echo\"($1)"), "{}", c.plan.sql);
        assert_eq!(c.plan.params, [Param { value: r#"{"k":1}"#.into(), type_oid: oid::JSONB }]);
        assert_eq!(call("ping", &[], None, "").unwrap().shape, Shape::Void);
    }

    #[test]
    fn a_list_of_objects_is_one_argument_or_one_call() {
        let plan = |name: &str, body: &str| {
            let (args, objects) = body_args(serde_json::from_str(body).unwrap()).unwrap();
            let query = parse_query("", &Limits::default()).unwrap();
            let (count, role) = (Count::None, Role::Anon);
            let body = Some(body);
            let call = Call {
                schema: "api",
                name,
                args: &args,
                body,
                objects,
                single_object: false,
                post: true,
                query: &query,
                count,
                role,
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
            assert!(body_args(serde_json::from_str(uneven).unwrap()).is_none(), "{uneven}");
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
    }
}
