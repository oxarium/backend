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
    assert_eq!(parse("select=").select, vec![SelectItem::Star]);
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
    // `+` stays `+` (timestamps with an offset).
    assert_eq!(parse("x=eq.2024-01-01T00:00:00+07:00").conditions[0].value, value(Op::Eq, "2024-01-01T00:00:00+07:00"));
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
    assert_eq!(operands[2], &Operand::Quantified { all: false, values: vec!["a*".into(), "b,c".into()] });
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
    for (q, param) in [
        ("select=a,,b", "select"),
        ("select=a(b", "select"),
        ("select=...a", "select"),
        ("x=nope.1", "filter"),
        ("x=eq", "filter"),
        ("x=in.(1,2", "filter"),
        ("x=is.maybe", "filter"),
        ("or=x.eq.1", "or"),
        ("or=(x.eq.1", "or"),
        ("and=(x.eq.1))", "and"),
        ("order=a.b.c", "order"),
        ("limit=-1", "limit"),
        ("offset=x", "offset"),
    ] {
        let e = error(q);
        assert_eq!(e.code, "PGRST100", "{q}");
        assert!(e.message.contains(&format!("failed to parse {param} parameter")), "{q}: {}", e.message);
        assert!(e.message.contains("(line 1, column "), "{q}: {}", e.message);
    }
    let e = error("x=nope.1");
    assert!(e.message.ends_with("(line 1, column 1)"), "{}", e.message);
}

#[test]
fn limits_are_enforced_while_parsing() {
    let limits = Limits { max_filters: 5, max_logic_depth: 2, max_embed_depth: 2, max_select_items: 4 };
    let run = |q: &str| parse_query(q, &limits);
    assert!(run("x=in.(1,2,3,4)").is_ok());
    assert!(run("x=in.(1,2,3,4,5,6)").is_err());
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
