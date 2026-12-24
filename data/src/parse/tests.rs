use super::*;

fn parse(q: &str) -> Query {
    parse_query(q, &Limits::default()).unwrap_or_else(|e| panic!("{q}: {e}"))
}

fn error(q: &str) -> ParseError {
    match parse_query(q, &Limits::default()) {
        Ok(parsed) => panic!("{q} parsed: {parsed:?}"),
        Err(e) => e,
    }
}

fn col(name: &str) -> Field {
    Field { name: name.to_owned(), json: Vec::new() }
}

fn value(op: Op, v: &str) -> Condition {
    Condition::Filter { field: col("x"), negate: false, op, operand: Operand::Value(v.to_owned()) }
}

#[test]
fn without_select_everything_is_selected() {
    let q = parse("");
    assert_eq!(q.select, vec![SelectItem::Star]);
    // As PostgREST: `select=` is an empty list, the first `select` wins (even without `=`), and
    // a key without `=` is ignored.
    assert_eq!(parse("select=").select, Vec::new());
    assert_eq!(parse("select&select=id").select, vec![SelectItem::Star]);
    assert_eq!(
        parse("select=id&select=name").select,
        vec![SelectItem::Column { field: col("id"), alias: None, cast: None }]
    );
    assert!(parse("x&y=eq.1").conditions.len() == 1);
}

#[test]
fn select_columns_aliases_casts_and_json() {
    let q = parse("select=id,full:name,price::text,data->a->>b,data->0,first:data->>name::int");
    assert_eq!(
        q.select,
        vec![
            SelectItem::Column { field: col("id"), alias: None, cast: None },
            SelectItem::Column { field: col("name"), alias: Some("full".into()), cast: None },
            SelectItem::Column { field: col("price"), alias: None, cast: Some("text".into()) },
            SelectItem::Column {
                field: Field {
                    name: "data".into(),
                    json: vec![
                        JsonStep { text: false, key: JsonKey::Name("a".into()) },
                        JsonStep { text: true, key: JsonKey::Name("b".into()) },
                    ],
                },
                alias: None,
                cast: None,
            },
            SelectItem::Column {
                field: Field { name: "data".into(), json: vec![JsonStep { text: false, key: JsonKey::Index(0) }] },
                alias: None,
                cast: None,
            },
            SelectItem::Column {
                field: Field {
                    name: "data".into(),
                    json: vec![JsonStep { text: true, key: JsonKey::Name("name".into()) }]
                },
                alias: Some("first".into()),
                cast: Some("int".into()),
            },
        ]
    );
}

#[test]
fn select_embeds_with_hints_joins_and_spreads() {
    let q = parse("select=id,author:users!posts_author_fkey!inner(name,*),...tags(label),comments()");
    assert_eq!(q.select.len(), 4);
    assert_eq!(
        q.select[1],
        SelectItem::Embed {
            relation: "users".into(),
            alias: Some("author".into()),
            hint: Some("posts_author_fkey".into()),
            join: Some(Join::Inner),
            spread: false,
            select: vec![SelectItem::Column { field: col("name"), alias: None, cast: None }, SelectItem::Star],
        }
    );
    assert!(matches!(&q.select[2], SelectItem::Embed { spread: true, relation, .. } if relation == "tags"));
    assert!(matches!(&q.select[3], SelectItem::Embed { select, .. } if select.is_empty()));
}

#[test]
fn names_may_be_quoted_or_hold_dashes_spaces_and_letters_of_any_script() {
    let q = parse("select=%22a,b%22,first-name,with space,名前");
    let names: Vec<&str> = q
        .select
        .iter()
        .map(|i| match i {
            SelectItem::Column { field, .. } => field.name.as_str(),
            _ => "",
        })
        .collect();
    assert_eq!(names, ["a,b", "first-name", "with space", "名前"]);
}

#[test]
fn filters_take_the_rest_of_the_value() {
    let q = parse("x=eq.a,b.c&x=like.*%25*&x=not.gt.5");
    assert_eq!(q.conditions[0].value, value(Op::Eq, "a,b.c"));
    assert_eq!(q.conditions[1].value, value(Op::Like, "*%*"));
    assert_eq!(
        q.conditions[2].value,
        Condition::Filter { field: col("x"), negate: true, op: Op::Gt, operand: Operand::Value("5".into()) }
    );
    // `+` is a space: `URLSearchParams` writes a space as `+` and a plus as `%2B`.
    assert_eq!(parse("x=eq.Hello+world").conditions[0].value, value(Op::Eq, "Hello world"));
    assert_eq!(
        parse("x=eq.2024-01-01T00:00:00%2B07:00").conditions[0].value,
        value(Op::Eq, "2024-01-01T00:00:00+07:00")
    );
    assert_eq!(
        parse("first+name=eq.a").conditions[0].value,
        Condition::Filter { field: col("first name"), negate: false, op: Op::Eq, operand: Operand::Value("a".into()) }
    );
}

#[test]
fn spaces_around_tokens_are_skipped_and_values_keep_theirs() {
    let q = parse("or=(x.eq.1, x.eq.2)&and=( x.eq.a b , or( x.gt.0 ,x.lt.9 ) )");
    let Condition::Logic { items, .. } = &q.conditions[0].value else { panic!("or") };
    assert_eq!(items, &vec![value(Op::Eq, "1"), value(Op::Eq, "2")]);
    let Condition::Logic { items, .. } = &q.conditions[1].value else { panic!("and") };
    assert_eq!(items[0], value(Op::Eq, "a b "));
    assert!(matches!(&items[1], Condition::Logic { all: false, items, .. } if items.len() == 2));
    let q = parse("select=id, name , author:users( name ),...tags ( label )&order=name.desc , id");
    assert_eq!(q.select.len(), 4);
    assert!(matches!(&q.select[1], SelectItem::Column { field, .. } if field.name == "name"));
    assert!(
        matches!(&q.select[2], SelectItem::Embed { relation, select, .. } if relation == "users" && select.len() == 1)
    );
    assert_eq!(q.order[0].value.len(), 2);
    assert_eq!(q.order[0].value[1].field, col("id"));
    // An `in` list keeps the spaces of its elements, not those after `(`.
    let q = parse("x=in.( a, b )");
    let Condition::Filter { operand, .. } = &q.conditions[0].value else { panic!("in") };
    assert_eq!(operand, &Operand::List(vec!["a".into(), " b ".into()]));
}

#[test]
fn json_keys_indexes_and_quoted_names_with_dots() {
    let path = |q: &str| match &parse(q).conditions[0].value {
        Condition::Filter { field, .. } => field.clone(),
        Condition::Logic { .. } => panic!("logic"),
    };
    let key = |text: bool, k: &str| JsonStep { text, key: JsonKey::Name(k.into()) };
    assert_eq!(path("data->>@type=eq.1").json, vec![key(true, "@type")]);
    assert_eq!(path("data->>a/b=eq.1").json, vec![key(true, "a/b")]);
    assert_eq!(path("data->a-b->>c=eq.1").json, vec![key(false, "a-b"), key(true, "c")]);
    assert_eq!(path("data->-1=eq.1").json, vec![JsonStep { text: false, key: JsonKey::Index(-1) }]);
    assert_eq!(path("data->%220%22=eq.1").json, vec![key(false, "0")]);
    assert_eq!(path("%22a.b%22=eq.1"), col("a.b"));
    assert_eq!(path("data->>%22a.b%22=eq.1").json, vec![key(true, "a.b")]);
    let q = parse("posts.%22a.b%22=eq.1");
    assert_eq!(q.conditions[0].path, vec!["posts".to_owned()]);
}

#[test]
fn counts_are_columns_and_aggregates_are_refused() {
    let q = parse("select=id,posts(count)");
    assert!(matches!(
        &q.select[1],
        SelectItem::Embed { select, .. } if select == &vec![SelectItem::Column { field: col("count"), alias: None, cast: None }]
    ));
    for q in [
        "select=count()",
        "select=total:count()::int",
        "select=amount.sum()",
        "select=amount::int.avg()",
        "select=posts(id.max())",
    ] {
        assert_eq!(error(q).code, "PGRST123", "{q}");
    }
}

#[test]
fn quoted_values_are_quoted_only_before_a_comma_or_paren() {
    let q = parse("x=in.(%22a%22b,c)&or=(x.eq.%22y%22z,x.eq.1)&x=like(any).{a*,%22b c%22,NULL}");
    let Condition::Filter { operand, .. } = &q.conditions[0].value else { panic!("in") };
    assert_eq!(operand, &Operand::List(vec!["\"a\"b".into(), "c".into()]));
    let Condition::Logic { items, .. } = &q.conditions[1].value else { panic!("or") };
    assert_eq!(items[0], value(Op::Eq, "\"y\"z"));
    let Condition::Filter { operand, .. } = &q.conditions[2].value else { panic!("like") };
    assert_eq!(operand, &Operand::Quantified { all: false, text: "{a*,\"b c\",NULL}".into() });
    // `neq` takes no quantifier.
    assert!(parse_query("x=neq(any).{1}", &Limits::default()).is_err());
}

#[test]
fn lists_quantifiers_is_and_full_text_search() {
    let q = parse(
        "x=in.(1,%222,3%22,%22a%5C%22b%22)&x=is.NULL&x=like(any).{a*,%22b,c%22}&x=fts(english).cat&x=plfts.fat cats",
    );
    let operands: Vec<&Operand> = q
        .conditions
        .iter()
        .map(|c| match &c.value {
            Condition::Filter { operand, .. } => operand,
            Condition::Logic { .. } => panic!("logic"),
        })
        .collect();
    assert_eq!(operands[0], &Operand::List(vec!["1".into(), "2,3".into(), "a\"b".into()]));
    assert_eq!(operands[1], &Operand::Is(IsValue::Null));
    assert_eq!(operands[2], &Operand::Quantified { all: false, text: "{a*,\"b,c\"}".into() });
    assert_eq!(operands[3], &Operand::Search { config: Some("english".into()), text: "cat".into() });
    assert_eq!(operands[4], &Operand::Search { config: None, text: "fat cats".into() });
    assert_eq!(
        parse("x=in.()").conditions[0].value,
        Condition::Filter { field: col("x"), negate: false, op: Op::In, operand: Operand::List(Vec::new()) }
    );
}

#[test]
fn logic_trees_nest_and_negate() {
    let q =
        parse("or=(x.eq.1,x.in.(2,3),and(y.gt.0,not.or(z.is.null,z.eq.%22a,b%22)))&posts.not.and=(x.cs.{1,2},x.lt.9)");
    let Condition::Logic { negate: false, all: false, items } = &q.conditions[0].value else { panic!("or") };
    assert_eq!(items.len(), 3);
    let Condition::Logic { all: true, items: inner, .. } = &items[2] else { panic!("and") };
    let Condition::Logic { negate: true, all: false, items: deepest } = &inner[1] else { panic!("not.or") };
    assert_eq!(
        deepest[1],
        Condition::Filter { field: col("z"), negate: false, op: Op::Eq, operand: Operand::Value("a,b".into()) }
    );
    assert_eq!(q.conditions[1].path, vec!["posts".to_owned()]);
    let Condition::Logic { negate: true, all: true, items } = &q.conditions[1].value else { panic!("not.and") };
    assert_eq!(
        items[0],
        Condition::Filter { field: col("x"), negate: false, op: Op::Cs, operand: Operand::Value("{1,2}".into()) }
    );
}

#[test]
fn order_limit_and_offset_also_for_embeds() {
    let q = parse("order=name.desc.nullslast,author(name),id&posts.order=id.asc&limit=10&offset=20&posts.limit=3");
    assert_eq!(q.order[0].path, Vec::<String>::new());
    assert_eq!(
        q.order[0].value,
        vec![
            OrderTerm { relation: None, field: col("name"), descending: true, nulls_first: Some(false) },
            OrderTerm { relation: Some("author".into()), field: col("name"), descending: false, nulls_first: None },
            OrderTerm { relation: None, field: col("id"), descending: false, nulls_first: None },
        ]
    );
    assert_eq!(q.order[1].path, vec!["posts".to_owned()]);
    assert_eq!(q.limit, vec![Scoped { path: Vec::new(), value: 10 }, Scoped { path: vec!["posts".into()], value: 3 }]);
    assert_eq!(q.offset, vec![Scoped { path: Vec::new(), value: 20 }]);
}

#[test]
fn embedded_filters_carry_their_path() {
    let q = parse("posts.comments.likes=gt.3");
    assert_eq!(q.conditions[0].path, vec!["posts".to_owned(), "comments".to_owned()]);
    assert!(matches!(&q.conditions[0].value, Condition::Filter { field, .. } if field.name == "likes"));
}

#[test]
fn errors_are_pgrst100_with_the_column() {
    for (q, what) in [
        ("select=a,,b", "select parameter (a,,b)"),
        ("select=a(b", "select parameter"),
        ("select=...a", "select parameter"),
        ("x=nope.1", "filter (nope.1)"),
        ("x=eq", "filter"),
        ("x=in.(1,2", "filter"),
        ("x=is.maybe", "filter"),
        ("a-=eq.1", "tree path (a-)"),
        ("or=x.eq.1", "logic tree (x.eq.1)"),
        ("or=(x.eq.1", "logic tree"),
        ("not.and=(x.eq.1))", "logic tree ((x.eq.1)))"),
        ("order=a.b.c", "order (a.b.c)"),
    ] {
        let e = error(q);
        assert_eq!(e.code, "PGRST100", "{q}");
        assert!(e.message.starts_with(&format!("\"failed to parse {what}")), "{q}: {}", e.message);
        assert!(e.message.contains("(line 1, column "), "{q}: {}", e.message);
    }
    let e = error("x=nope.1");
    assert!(e.message.ends_with("(line 1, column 1)"), "{}", e.message);
    let e = error("order=id.sideways");
    assert!(e.message.ends_with("(line 1, column 4)"), "{}", e.message);
    assert_eq!(e.details.as_deref(), Some(r#"unexpected "s" expecting "asc", "desc", "nullsfirst" or "nullslast""#));
    let e = error("order=id.desc.x");
    assert_eq!(e.details.as_deref(), Some(r#"unexpected "x" expecting "nullsfirst" or "nullslast""#));
}

#[test]
fn limit_and_offset_are_read_as_postgrest_reads_them() {
    let q = parse("limit=x&offset=y");
    assert!(q.limit.is_empty() && q.offset.is_empty(), "not a number: no limit");
    let q = parse("limit=99999999999999999999999&offset=-3");
    assert_eq!((q.limit[0].value, q.offset[0].value), (u64::MAX, 0));
    let e = error("limit=-1");
    assert_eq!((e.code, e.details.as_deref()), ("PGRST103", Some("Limit should be greater than or equal to zero.")));
    assert_eq!(parse("limit=-0").limit[0].value, 0);
}

#[test]
fn limits_are_enforced_while_parsing() {
    let limits = Limits {
        max_filters: 5,
        max_logic_depth: 2,
        max_embed_depth: 2,
        max_select_items: 4,
        max_order_terms: 3,
        max_json_steps: 2,
    };
    let run = |q: &str| parse_query(q, &limits);
    // The elements of an `in` list do not count; the patterns of a quantifier do.
    let ids: Vec<String> = (0..300).map(|i| i.to_string()).collect();
    assert!(run(&format!("x=in.({})", ids.join(","))).is_ok());
    assert!(run("x=like(any).{a,b,c,d}").is_ok());
    assert!(run("x=like(any).{a,b,c,d,e,f}").is_err());
    assert!(run("order=a,b,c").is_ok());
    assert!(run("order=a,b&posts.order=c,d").is_err());
    assert!(run("x->a->b=eq.1").is_ok());
    assert!(run("x->a->b->c=eq.1").is_err());
    assert!(run("a.b.x=eq.1").is_ok());
    assert!(run("a.b.c.x=eq.1").is_err());
    assert!(run("a.b.c.or=(x.eq.1)").is_err());
    assert!(run("x=eq.1&x=eq.2&x=eq.3&x=eq.4&x=eq.5&x=eq.6").is_err());
    assert!(run("or=(a.eq.1,and(b.eq.2))").is_ok());
    assert!(run("or=(a.eq.1,and(b.eq.2,or(c.eq.3)))").is_err());
    assert!(run("select=a(b(c))").is_ok());
    assert!(run("select=a(b(c(d)))").is_err());
    assert!(run("select=a,b,c,d,e").is_err());
    // A deep tree is refused at its limit, not after recursing through it.
    let deep = format!("or=({}x.eq.1{})", "and(".repeat(10_000), ")".repeat(10_000));
    assert!(parse_query(&deep, &Limits::default()).is_err());
    let deep = format!("select={}x{}", "a(".repeat(10_000), ")".repeat(10_000));
    assert!(parse_query(&deep, &Limits::default()).is_err());
}

#[test]
fn percent_decoding_and_invalid_input() {
    assert_eq!(parse("x=eq.%41%zz%").conditions[0].value, value(Op::Eq, "A%zz%"));
    assert!(parse_query("x=eq.%ff", &Limits::default()).is_err());
    // Write parameters are not filters.
    assert!(parse("columns=a,b&on_conflict=id").conditions.is_empty());
}

#[test]
fn nothing_panics_on_arbitrary_bytes() {
    // A small deterministic corpus of mutations; the fuzz target goes further.
    let seeds =
        ["select=a(b,c:d!e(f))", "or=(a.eq.1,and(b.in.(1,\"2\"),c.like(any).{x}))", "order=a(b).desc", "x=fts(e).q"];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for seed in seeds {
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bytes = seed.as_bytes().to_vec();
            let at = (state as usize) % bytes.len();
            match state % 3 {
                0 => bytes[at] = b"(),.\"{}:!*-%&=\\"[(state >> 8) as usize % 15],
                1 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, (state >> 16) as u8 & 0x7f),
            }
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = parse_query(text, &Limits::default());
            }
        }
    }
}

#[test]
fn the_conformance_cases_parse_or_fail_without_panicking() {
    // Each case is on one line, its query without `"` or `\` (they are percent-encoded).
    let cases = include_str!("../../conformance/queries.json");
    let queries: Vec<&str> = cases
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"query\": \""))
        .map(|l| l.trim_end_matches(',').trim_end_matches('"'))
        .collect();
    assert!(queries.len() >= 30, "{}", queries.len());
    for q in queries {
        assert!(!q.contains(['"', '\\']), "{q}");
        let _ = parse_query(q, &Limits::default());
    }
    assert_eq!(error("select=count()").code, "PGRST123");
    assert!(parse_query(&format!("id=in.({})", ["1"; 300].join(",")), &Limits::default()).is_ok());
}

#[test]
fn columns_and_on_conflict_are_lists_of_names() {
    let q = parse("columns=id,%22full%20name%22,%22a%22%22b%22&on_conflict=id");
    assert_eq!(q.columns, Some(vec!["id".to_owned(), "full name".to_owned(), "a\"b".to_owned()]));
    assert_eq!(q.on_conflict, Some(vec!["id".to_owned()]));
    assert!(q.conditions.is_empty(), "neither is a filter");
    for bad in ["columns=", "columns=a,,b", "on_conflict=a,", "columns=%22a"] {
        let e = parse_query(bad, &Limits::default()).unwrap_err();
        assert_eq!(e.code, "PGRST100", "{bad}");
    }
}
