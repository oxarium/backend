use super::*;
use crate::parse::{Limits, parse_query};
use crate::schema::{ForeignKey, Keys, Listed, Relation};

const INT4: (u32, u32) = (23, 1007);
const TEXT: (u32, u32) = (25, 1009);
const JSONB: (u32, u32) = (3802, 3807);
const TEXTS: (u32, u32) = (1009, 0);
const TIMESTAMPTZ: (u32, u32) = (1184, 1185);

/// What `public.name` is made of.
fn rel<'a>(name: &'a str, columns: &[(&str, (u32, u32))], unique: &[&[&str]]) -> (&'a str, Listed, String) {
    let columns = columns.iter().map(|(name, (t, a))| Column {
        name,
        type_oid: *t,
        array_oid: *a,
        variable_length: ![23, 1184].contains(t),
    });
    let unique: Vec<Vec<String>> = unique.iter().map(|u| u.iter().map(|c| (*c).to_owned()).collect()).collect();
    (name, columns.collect(), Keys::text(&unique))
}

fn fixture() -> Schema {
    let mut s = Schema::new();
    let mut add = |(name, columns, unique): (&str, Listed, String)| {
        let r = Relation { schema: "public", name, columns: columns.columns(), unique: Keys::of(&unique) };
        s.add_relation(&r).unwrap_or_else(|| panic!("twice"))
    };
    let users = add(rel(
        "users",
        &[("id", INT4), ("name", TEXT), ("email", TEXT), ("data", JSONB), ("manager_id", INT4)],
        &[&["id"]],
    ));
    let posts = add(rel(
        "posts",
        &[("id", INT4), ("user_id", INT4), ("title", TEXT), ("body", TEXT), ("tags", TEXTS)],
        &[&["id"]],
    ));
    let comments = add(rel("comments", &[("id", INT4), ("post_id", INT4), ("body", TEXT)], &[&["id"]]));
    let profiles = add(rel("profiles", &[("user_id", INT4), ("bio", TEXT)], &[&["user_id"]]));
    let tags = add(rel("tags", &[("id", INT4), ("label", TEXT)], &[&["id"]]));
    let messages =
        add(rel("messages", &[("id", INT4), ("sender_id", INT4), ("receiver_id", INT4), ("text", TEXT)], &[&["id"]]));
    let post_tags = add(rel("post_tags", &[("post_id", INT4), ("tag_id", INT4)], &[&["post_id", "tag_id"]]));
    let wide: Vec<(String, (u32, u32))> = (0..60).map(|i| (format!("c{i}"), INT4)).collect();
    let wide: Vec<(&str, (u32, u32))> = wide.iter().map(|(n, t)| (n.as_str(), *t)).collect();
    add(rel("wide", &wide, &[]));
    add(rel(
        "items",
        &[("id", INT4), ("name", TEXT), ("note", TEXT), ("data", JSONB), ("created_at", TIMESTAMPTZ), ("a.b", TEXT)],
        &[&["id"]],
    ));
    for (name, from, from_column, to) in [
        ("users_manager_id_fkey", users, "manager_id", users),
        ("posts_user_id_fkey", posts, "user_id", users),
        ("comments_post_id_fkey", comments, "post_id", posts),
        ("profiles_user_id_fkey", profiles, "user_id", users),
        ("post_tags_post_id_fkey", post_tags, "post_id", posts),
        ("post_tags_tag_id_fkey", post_tags, "tag_id", tags),
        ("messages_sender_id_fkey", messages, "sender_id", users),
        ("messages_receiver_id_fkey", messages, "receiver_id", users),
    ] {
        assert!(s.add_foreign_key(&ForeignKey {
            name,
            from,
            from_columns: Names::of(from_column),
            to,
            to_columns: Names::of("id"),
        }));
    }
    s
}

fn run(relation: &str, q: &str, role: Role, count: Count) -> Result<Plan, PlanError> {
    let query = parse_query(q, &Limits::default()).unwrap_or_else(|e| panic!("{q}: {e}"));
    let read = Read { schema: "public", relation, query: &query, count, role };
    plan_read(&fixture(), &read, &PlanLimits::default())
}

fn plan_on(relation: &str, q: &str) -> Plan {
    run(relation, q, Role::Anon, Count::None).unwrap_or_else(|e| panic!("{q}: {e:?}"))
}

fn plan(q: &str) -> Plan {
    plan_on("users", q)
}

fn refused_on(relation: &str, q: &str) -> PlanError {
    match run(relation, q, Role::Anon, Count::None) {
        Ok(p) => panic!("{q} planned: {}", p.sql),
        Err(e) => e,
    }
}

fn has(p: &Plan, value: &str, type_oid: u32) -> bool {
    p.params.iter().any(|x| x.value == value && x.type_oid == type_oid)
}

#[test]
fn columns_filters_order_and_the_row_limit() {
    let p = plan("select=id,full:name&name=eq.Ann&order=id.desc.nullslast&limit=5000");
    assert!(p.sql.starts_with("SELECT NULL::pg_catalog.int8 AS total, CASE WHEN "), "{}", p.sql);
    assert!(
        p.sql.contains("(SELECT t1.\"id\", t1.\"name\" FROM \"public\".\"users\" t1 WHERE t1.\"name\" = $3"),
        "{}",
        p.sql
    );
    assert!(p.sql.contains(" ORDER BY t1.\"id\" DESC NULLS LAST LIMIT 1000)"), "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.json_build_object($1, a2.\"id\", $2, a2.\"name\") END AS j"), "{}", p.sql);
    assert_eq!(
        p.params,
        vec![
            Param { value: "id".into(), type_oid: 25 },
            Param { value: "full".into(), type_oid: 25 },
            Param { value: "Ann".into(), type_oid: 25 },
        ]
    );
    let p = run("users", "select=id&offset=20", Role::Anon, Count::Exact).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(
        p.sql.contains("(SELECT pg_catalog.count(*) FROM \"public\".\"users\" t1 WHERE true) AS total"),
        "{}",
        p.sql
    );
    // An empty page has a total too.
    assert!(
        p.sql.starts_with("SELECT c.total, q.j FROM (SELECT (SELECT ") && p.sql.ends_with(") q ON true"),
        "{}",
        p.sql
    );
    // The offset is a parameter: the pages of a pager share one statement.
    assert!(p.sql.contains(" LIMIT 1000 OFFSET $1)"), "{}", p.sql);
    assert!(has(&p, "20", 20));
}

#[test]
fn columns_under_their_own_names_are_the_row_itself() {
    let p = plan("select=id,name");
    assert_eq!(
        p.sql,
        "SELECT NULL::pg_catalog.int8 AS total, CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0)) \
         > 8388608 THEN auth.data_api_embed_too_large() ELSE pg_catalog.row_to_json(a2) END AS j \
         FROM (SELECT t1.\"id\", t1.\"name\" FROM \"public\".\"users\" t1 WHERE true LIMIT 1000) a2"
    );
    assert!(p.params.is_empty(), "no key to send: {:?}", p.params);
    // The page holds the answer's columns and no other, whatever the filters and the order read.
    let p = plan("select=name&id=eq.1&order=email");
    assert!(p.sql.contains("row_to_json(a2)") && p.sql.contains("(SELECT t1.\"name\" FROM"), "{}", p.sql);
    // An alias, a cast, a JSON path, a column asked for twice, an embed: pairs, the keys as parameters.
    for q in
        ["select=id,full:name", "select=id::text,name", "select=id,data->a", "select=id,id", "select=id,posts(count)"]
    {
        let p = plan(q);
        assert!(p.sql.contains("pg_catalog.json_build_object($") && !p.sql.contains("row_to_json"), "{q}: {}", p.sql);
        assert!(has(&p, "id", 25), "{q}: {:?}", p.params);
    }
    // Each level for itself, also in the answer of a write.
    let p = plan("select=id,posts(id,title)");
    assert!(p.sql.contains("json_build_object($1, a2.\"id\", $2, COALESCE("), "{}", p.sql);
    assert!(p.sql.contains("row_to_json(a5)"), "{}", p.sql);
}

#[test]
fn no_byte_of_the_request_reaches_the_sql() {
    let q = "select=zq7a:name,data->>zq7k,zq7p:posts(zq7b:title,comments(body)),zq7s:profiles(bio)\
             &name=eq.zq7v&or=(name.like.zq7*,id.in.(1,zq7),email.is.null)&zq7p.title=fts(english).zq7w\
             &data->>zq7j=eq.x&zq7p.order=title.desc&zq7p.limit=3&zq7p.comments.body=ilike(any).{zq7x*}";
    let p = plan(q);
    assert!(!p.sql.contains("zq7"), "{}", p.sql);
    assert!(!p.sql.contains("english"), "{}", p.sql);
    for value in ["zq7a", "zq7k", "zq7p", "zq7b", "zq7v", "zq7w", "zq7j", "zq7s"] {
        assert!(has(&p, value, 25), "{value}: {:?}", p.params);
    }
    assert!(has(&p, "zq7%", 25));
    assert!(has(&p, "{\"1\",\"zq7\"}", 1007));
    assert!(has(&p, "english", 3734));
    assert!(has(&p, "{zq7x%}", 1009));
}

#[test]
fn embeds_of_every_kind() {
    let p = plan_on("posts", "select=id,users(name),comments(body),tags(label)");
    // To-many: an array with the byte cap; to-one: one row.
    assert_eq!(
        p.sql.matches("pg_catalog.json_agg(CASE WHEN x.s > 2621440 THEN auth.data_api_embed_too_large()").count(),
        2
    );
    assert!(p.sql.contains("pg_catalog.sum(pg_catalog.pg_column_size(y.j)) OVER (ROWS UNBOUNDED PRECEDING)"));
    assert!(p.sql.contains("FROM \"public\".\"users\" t"), "{}", p.sql);
    assert!(p.sql.contains(" = a2.\"user_id\" LIMIT 1)"), "the author by posts.user_id, one row: {}", p.sql);
    assert!(p.sql.contains("EXISTS (SELECT 1 FROM \"public\".\"post_tags\" j"), "{}", p.sql);
    assert!(p.sql.contains("COALESCE(e"), "{}", p.sql);
    // One-to-one through a unique key is an object.
    let p = plan("select=id,profiles(bio)");
    assert!(!p.sql.contains("json_agg"), "{}", p.sql);
    // A spread puts the columns of a to-one into the parent.
    let p = plan_on("posts", "select=title,...users(name)");
    assert!(p.sql.contains(" AS s1, ("), "{}", p.sql);
    assert!(p.sql.contains(".s1)"), "{}", p.sql);
    // An order by a to-one embed.
    let p = plan_on("posts", "select=title,users(name)&order=users(name).desc");
    assert!(p.sql.contains("ORDER BY (SELECT o"), "{}", p.sql);
}

#[test]
fn count_counts_every_row_that_matches() {
    let p = plan("select=id,posts(count)&posts.title=eq.x");
    let at =
        p.sql.find("pg_catalog.json_build_array(pg_catalog.json_build_object(").unwrap_or_else(|| panic!("{}", p.sql));
    let lateral = &p.sql[at..];
    let lateral = &lateral[..lateral.find(" ON true").unwrap_or(lateral.len())];
    assert!(lateral.contains("pg_catalog.count(*)"), "{lateral}");
    assert!(!lateral.contains("LIMIT"), "all rows count, not the first 1 000: {lateral}");
    assert!(has(&p, "count", 25));
    let p = plan("select=count");
    assert!(
        p.sql.starts_with("SELECT NULL::pg_catalog.int8 AS total, (SELECT pg_catalog.json_build_object($1, "),
        "{}",
        p.sql
    );
    assert_eq!(refused_on("users", "select=id,count").code, "42803");
    assert_eq!(refused_on("users", "select=id,posts(id,count)").code, "42803");
}

#[test]
fn inner_embeds_and_null_filters_cut_the_parent() {
    let p = run("users", "select=id,posts!inner(title)&posts.title=eq.x", Role::Anon, Count::Exact)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(p.sql.matches("WHERE EXISTS (SELECT 1 FROM \"public\".\"posts\" x").count(), 2, "{}", p.sql);
    let p = plan("select=id,posts(title)&posts=is.null");
    assert!(p.sql.contains("WHERE NOT EXISTS (SELECT 1 FROM \"public\".\"posts\" x"), "{}", p.sql);
    // Inside a tree too, the sign is worked out: `EXISTS`, never `NOT (NOT EXISTS …)`.
    let p = plan("select=id,posts(title)&or=(posts.not.is.null,id.eq.1)&and=(posts.is.null,id.gt.0)");
    assert!(p.sql.contains("WHERE (EXISTS (SELECT 1 FROM \"public\".\"posts\" x"), "{}", p.sql);
    assert!(p.sql.contains("AND (NOT EXISTS (SELECT 1 FROM \"public\".\"posts\" x"), "{}", p.sql);
    assert!(!p.sql.contains("NOT (NOT"), "{}", p.sql);
    let p = plan("select=id,posts(title)&posts=not.is.null");
    assert!(p.sql.contains("WHERE EXISTS (SELECT 1 FROM \"public\".\"posts\" x"), "{}", p.sql);
}

#[test]
fn values_are_typed_parameters() {
    let p = plan_on(
        "posts",
        "id=in.(1,%22a%5C%22b%22)&tags=cs.{a,b}&title=like(any).{a*,b*}&title=ilike.*x*&body=fts.cat&id=isdistinct.3",
    );
    assert!(has(&p, "{\"1\",\"a\\\"b\"}", 1007), "{:?}", p.params);
    assert!(p.sql.contains("t1.\"id\" = ANY ($"), "{}", p.sql);
    assert!(has(&p, "{a,b}", 1009));
    assert!(p.sql.contains("t1.\"tags\" @> $"), "{}", p.sql);
    assert!(has(&p, "{a%,b%}", 1009));
    assert!(p.sql.contains("t1.\"title\" LIKE ANY ($"), "{}", p.sql);
    assert!(has(&p, "%x%", 25));
    assert!(p.sql.contains("pg_catalog.to_tsvector(t1.\"body\") @@ pg_catalog.to_tsquery($"), "{}", p.sql);
    assert!(p.sql.contains("t1.\"id\" IS DISTINCT FROM $"), "{}", p.sql);
    assert!(has(&p, "3", 23));
    let p = plan("select=id&data->a->>b=eq.x&data->0=eq.1&not.or=(id.gt.1,name.is.null)");
    assert!(p.sql.contains("((t1.\"data\"->$1)->>$2) = $3"), "{}", p.sql);
    assert!(has(&p, "a", 25) && has(&p, "b", 25) && has(&p, "x", 25));
    assert!(has(&p, "0", 23) && has(&p, "1", 3802));
    assert!(p.sql.contains("NOT (t1.\"id\" > $"), "{}", p.sql);
    // A negative index counts from the end of an array, as in Postgres.
    let p = plan("select=id,data->list->>-1&order=id&limit=3");
    assert!(has(&p, "-1", 23) && p.sql.contains("->$2)->>$3)"), "{} {:?}", p.sql, p.params);
}

#[test]
fn wide_rows_join_their_objects_past_fifty_pairs() {
    let p = plan_on("wide", "select=*,again:c0");
    assert_eq!(p.sql.matches("pg_catalog.json_build_object(").count(), 2, "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.array_to_string(ARRAY[pg_catalog.left(pg_catalog.substr(("), "{}", p.sql);
    assert_eq!(p.params.len(), 61);
    // Every column as it is: the row, however wide.
    let p = plan_on("wide", "select=*");
    assert!(p.sql.contains("pg_catalog.row_to_json(a2)") && p.params.is_empty(), "{}", p.sql);
}

#[test]
fn refusals_answer_as_postgrest() {
    let query = parse_query("", &Limits::default()).unwrap_or_else(|e| panic!("{e}"));
    let read = Read { schema: "public", relation: "nope", query: &query, count: Count::None, role: Role::Anon };
    let e = plan_read(&fixture(), &read, &PlanLimits::default()).err().unwrap_or_else(|| panic!("planned"));
    assert_eq!((e.status, e.code), (404, "PGRST205"));
    for (relation, q, status, code) in [
        ("users", "select=nope", 400, "42703"),
        ("users", "nope=eq.1", 400, "42703"),
        ("users", "order=nope", 400, "42703"),
        ("users", "select=id,comments(body)", 400, "PGRST200"),
        ("messages", "select=users(name)", 300, "PGRST201"),
        ("users", "select=id,messages(id)", 300, "PGRST201"),
        ("users", "select=id,nope_id(name)", 400, "PGRST200"),
        ("users", "posts.title=eq.1", 400, "PGRST108"),
        ("users", "offset=200000", 416, "PGRST103"),
        ("users", "select=name::regclass", 400, "42704"),
        ("posts", "select=...comments(body)", 400, "PGRST119"),
        ("users", "select=id,posts(title)&order=posts(title)", 400, "PGRST118"),
    ] {
        let e = refused_on(relation, q);
        assert_eq!((e.status, e.code), (status, code), "{q}: {e:?}");
    }
    // The server's key may page further.
    assert!(run("users", "offset=200000", Role::Service, Count::None).is_ok());
}

#[test]
fn the_conformance_cases_plan_or_refuse_without_panicking() {
    let cases = include_str!("../../conformance/queries.json");
    let schema = fixture();
    for q in cases.lines().filter_map(|l| l.trim().strip_prefix("\"query\": \"")) {
        let q = q.trim_end_matches(',').trim_end_matches('"');
        let Ok(query) = parse_query(q, &Limits::default()) else { continue };
        let read = Read { schema: "public", relation: "items", query: &query, count: Count::Exact, role: Role::Anon };
        if let Ok(p) = plan_read(&schema, &read, &PlanLimits::default()) {
            assert!(p.sql.starts_with("SELECT "), "{q}");
        }
    }
}

fn refused_with(relation: &str, q: &str, what: &str) {
    let started = std::time::Instant::now();
    let e = refused_on(relation, q);
    assert_eq!((e.status, e.code), (400, "PGRST100"), "{e:?}");
    assert!(e.message.starts_with(&format!("too many {what}")), "{}", e.message);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "refused only after {:?}", started.elapsed());
}

#[test]
fn filters_on_embeds_do_not_multiply_without_bound() {
    // 20 filters on embeds at each of four levels keep to 100 filters in 1.4 KB; written out, every
    // `EXISTS` repeats the next level's 20, 160 000 of them at the deepest level.
    let mut q = "select=id,users(id,users(id,users(id,users(id,users(id)))))".to_owned();
    for level in 1..=4 {
        for _ in 0..20 {
            q.push_str(&format!("&{}=not.is.null", vec!["users"; level].join(".")));
        }
    }
    assert!(q.len() < 2500, "{}", q.len());
    refused_with("users", &q, "conditions");
    // A few are fine.
    assert!(
        run("users", "select=id,users(id,users(id))&users=not.is.null&users.users=is.null", Role::Anon, Count::Exact)
            .is_ok()
    );
}

#[test]
fn stars_embeds_and_parameters_are_bounded() {
    refused_with("wide", &format!("select={}", vec!["*"; 70].join(",")), "selected values");
    refused_with("users", &format!("select=id{}", ",posts(id)".repeat(51)), "embedded resources");
    let q = format!("select={}{}", vec!["*"; 66].join(","), "&c0=eq.1".repeat(41));
    refused_with("wide", &q, "parameters");
    assert!(run("wide", &format!("select={}", vec!["*"; 66].join(",")), Role::Anon, Count::None).is_ok());
}

#[test]
fn a_long_statement_is_known_by_its_query() {
    // The widest relation has 60 columns, so eight stars are fewer than 500 values and nine are more.
    let schema = fixture();
    for short in ["", "select=*", "select=*,users(*),comments(*)&title=like.*a*&id=in.(1,2,3)", "%2", "%"] {
        assert!(!long(short, &schema), "{short}");
    }
    let many = |what: &str, n: usize| format!("select=id{}", what.repeat(n));
    assert!(!long(&many(",*", 8), &schema));
    for (what, n) in [(",*", 9), ("%2C%2A", 9), ("%2c%2a", 9), (",id", 501), ("%%2A", 9), ("%*", 9)] {
        assert!(long(&many(what, n), &schema), "{what}");
    }
}

#[test]
fn stored_sizes_are_checked_before_a_row_is_built() {
    let p = plan("select=name,data,posts(title)");
    assert!(
        p.sql.contains(
            "CASE WHEN (COALESCE(pg_catalog.octet_length(a2.\"name\")::pg_catalog.int8, 0) + \
             COALESCE(pg_catalog.pg_column_size(a2.\"data\")::pg_catalog.int8, 0)) > 8388608 \
             THEN auth.data_api_embed_too_large() ELSE pg_catalog.json_build_object("
        ),
        "{}",
        p.sql
    );
    assert!(p.sql.contains("pg_catalog.octet_length(a5.\"title\")::pg_catalog.int8, 0)) > 2621440 THEN"), "{}", p.sql);
    // The function is in `auth`, not in the platform's schema.
    assert!(!p.sql.contains("_platform"));
    assert!(EMBED_TOO_LARGE_SQL.contains("GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon"));
    // Integers have no size to check.
    assert!(!plan_on("wide", "select=c0").sql.contains("CASE WHEN"));
}

#[test]
fn an_embed_may_name_a_foreign_key_or_its_column() {
    let p = plan_on("messages", "select=text,from:sender_id(name),to:receiver_id(name)");
    assert!(!p.sql.contains("json_agg"), "both are to-one: {}", p.sql);
    assert!(has(&p, "from", 25) && has(&p, "to", 25));
    let p = plan_on("messages", "select=sender_id(name),messages_receiver_id_fkey(name)");
    assert!(has(&p, "sender_id", 25) && has(&p, "messages_receiver_id_fkey", 25), "the name as written is the key");
    let p = plan("select=id,messages!sender_id(text)");
    assert!(p.sql.contains("json_agg"), "{}", p.sql);
}

#[test]
fn a_table_that_refers_to_itself() {
    // The table's name: the children; the key's column: the parent; `table!column`: the children.
    assert!(plan("select=id,users(name)").sql.contains("json_agg"));
    assert!(!plan("select=id,manager_id(name)").sql.contains("json_agg"));
    assert!(plan("select=id,users!manager_id(name)").sql.contains("json_agg"));
    assert!(!plan("select=id,boss:users_manager_id_fkey(name)").sql.contains("json_agg"));
}

#[test]
fn paths_name_an_embed_by_its_table_or_its_alias() {
    let p = plan("select=id,written:posts(title)&posts.order=title&written.limit=2&written.title=eq.x");
    assert!(p.sql.contains(" ORDER BY t4.\"title\" LIMIT 2"), "{}", p.sql);
    assert!(has(&p, "x", 25));
    // `posts()` is not in the answer; it serves the filter.
    let p = plan("select=id,posts()&posts=not.is.null");
    assert!(p.sql.contains("WHERE EXISTS (SELECT 1 FROM \"public\".\"posts\""), "{}", p.sql);
    assert!(!has(&p, "posts", 25), "{:?}", p.params);
    assert!(!p.sql.contains("pg_catalog.json_agg"), "{}", p.sql);
}

#[test]
fn json_paths_on_any_column_and_search_on_text() {
    let p = plan_on("posts", "select=first:tags->>0&tags->>0=eq.a&title=fts(english).cat");
    assert!(p.sql.contains("(pg_catalog.to_jsonb(a2.\"tags\")->>$"), "{}", p.sql);
    assert!(p.sql.contains("(pg_catalog.to_jsonb(t1.\"tags\")->>$"), "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.to_tsvector($"), "{}", p.sql);
    assert_eq!(p.params.iter().filter(|x| x.value == "english" && x.type_oid == 3734).count(), 1);
    // JSON columns stay bare, so their indexes apply.
    assert!(!plan("data->>a=eq.1").sql.contains("to_jsonb"));
}

#[test]
fn a_repeated_filter_reuses_its_parameter() {
    // Each `posts=not.is.null` repeats the embed's filters in an `EXISTS`; the 30 KB value is still
    // sent once, so the parameters hold no more bytes than the request.
    let mut q = format!("select=id,posts(title)&posts.title=eq.{}", "v".repeat(30_000));
    q.push_str(&"&posts=not.is.null".repeat(99));
    let p = run("users", &q, Role::Anon, Count::Exact).unwrap_or_else(|e| panic!("{e:?}"));
    let bytes: usize = p.params.iter().map(|x| x.value.as_bytes().len()).sum();
    assert!(bytes <= q.len(), "{bytes} bytes of parameters from a request of {}", q.len());
    assert_eq!(p.params.iter().filter(|x| x.value.as_bytes().len() == 30_000).count(), 1);
    // A JSON key in a repeated filter too.
    let p = plan("select=id,posts(title)&posts.tags->>0=eq.a&posts=not.is.null&posts=not.is.null");
    assert_eq!(p.params.iter().filter(|x| x.value == "0").count(), 1, "{:?}", p.params);
    // By place, not by value: equal values elsewhere keep their own parameters, so the statement
    // text does not depend on the values.
    let same = plan("select=id&id=eq.1&name=eq.1");
    let other = plan("select=id&id=eq.1&name=eq.2");
    assert_eq!(same.sql, other.sql);
    assert_eq!(same.params.len(), other.params.len());
}

#[test]
fn every_value_of_variable_length_is_sized() {
    // An array is as large as text; only octet_length is cheaper, and only text and bytea have it.
    let p = plan_on("posts", "select=id,tags,title");
    assert!(p.sql.contains("COALESCE(pg_catalog.pg_column_size(a2.\"tags\")::pg_catalog.int8, 0)"), "{}", p.sql);
    assert!(p.sql.contains("COALESCE(pg_catalog.octet_length(a2.\"title\")::pg_catalog.int8, 0)"), "{}", p.sql);
    assert!(!p.sql.contains("(a2.\"id\")"), "an integer has no size to check: {}", p.sql);
}

#[test]
fn an_embed_of_empty_embeds_is_not_in_the_answer() {
    let p = plan("select=id,posts(comments())&posts.comments=not.is.null&posts=not.is.null");
    assert!(!has(&p, "posts", 25) && !has(&p, "comments", 25), "{:?}", p.params);
    assert_eq!(p.sql.matches("LEFT JOIN LATERAL").count(), 0, "no join for the embed: {}", p.sql);
    assert!(p.sql.contains("EXISTS (SELECT 1 FROM \"public\".\"comments\""), "{}", p.sql);
}

fn body(json: &str, columns: Option<&[String]>, array_allowed: bool) -> Result<Body, PlanError> {
    read_body(&bytes::Bytes::copy_from_slice(json.as_bytes()), columns, array_allowed)
}

fn write_plan(
    relation: &str,
    q: &str,
    role: Role,
    kind: WriteKind<'_>,
    representation: bool,
) -> Result<Plan, PlanError> {
    let query = parse_query(q, &Limits::default()).unwrap_or_else(|e| panic!("{q}: {e}"));
    let write = Write {
        schema: "public",
        relation,
        query: &query,
        role,
        kind,
        representation,
        missing_default: false,
        count: false,
        expected: Expected::default(),
    };
    plan_write(&fixture(), &write, &PlanLimits::default())
}

#[test]
fn a_body_is_one_object_or_objects_with_the_same_keys() {
    let one = body(r#"{"name":"Ann","email":"a@x"}"#, None, true).unwrap();
    assert_eq!((one.keys.clone(), one.array), (vec!["email".to_owned(), "name".to_owned()], false), "sorted");
    let many = body(r#"[{"name":"Ann","id":1},{"id":2,"name":"Bo"}]"#, None, true).unwrap();
    assert_eq!((many.keys.len(), many.array), (2, true));
    let e = body(r#"[{"name":"Ann"},{"id":2}]"#, None, true).unwrap_err();
    assert_eq!((e.code, e.message.as_str()), ("PGRST102", "All object keys must match"));
    let named = body(r#"[{"name":"Ann"},{"id":2}]"#, Some(&["name".to_owned()]), true).unwrap();
    assert_eq!(named.keys, ["name"], "columns names what is read");
    for bad in ["", "nope", "1", "[1]", "\"x\""] {
        assert_eq!(body(bad, None, true).unwrap_err().code, "PGRST102");
    }
    let twice = body("{}", Some(&["b".to_owned(), "a".to_owned(), "b".to_owned()]), true).unwrap();
    assert_eq!(twice.keys, ["a", "b"], "a column is written once");
    assert_eq!(body("[]", None, false).unwrap_err().code, "PGRST102", "an update takes one object");
    assert!(body("[]", None, true).unwrap().keys.is_empty());
}

#[test]
fn an_insert_reads_the_body_into_the_row_type() {
    let ann = body(r#"{"name":"Ann","email":"a@x"}"#, None, true).unwrap();
    let p = write_plan("users", "", Role::Anon, WriteKind::Insert { body: &ann, conflict: None }, false).unwrap();
    assert_eq!(
        p.sql,
        "INSERT INTO \"public\".\"users\" AS t1 (\"email\", \"name\") SELECT x2.\"email\", x2.\"name\" \
         FROM pg_catalog.json_populate_record(NULL::\"public\".\"users\", $1) x2",
        "without the rows nothing is returned"
    );
    assert_eq!(p.params, [Param { value: Text::Body(ann.json.clone()), type_oid: oid::JSON }]);
    assert!(!p.sql.contains("Ann"), "no byte of the body in the SQL");

    // The rows back: RETURNING what the answer reads, and the embed reads its own table.
    let p = write_plan(
        "posts",
        "select=id,title,users(name)",
        Role::Authenticated,
        WriteKind::Insert { body: &body(r#"[{"title":"a","user_id":1}]"#, None, true).unwrap(), conflict: None },
        true,
    )
    .unwrap();
    assert!(p.sql.contains("json_populate_recordset(NULL::\"public\".\"posts\", $1)"), "{}", p.sql);
    assert!(
        p.sql.contains("RETURNING t1.\"id\", t1.\"user_id\", t1.\"title\", t1.\"body\", t1.\"tags\")"),
        "{}",
        p.sql
    );
    assert!(p.sql.contains("FROM \"public\".\"users\""), "{}", p.sql);

    // A key that is not a column the caller may read.
    let refused = |json: &str| {
        let body = body(json, None, true).unwrap();
        write_plan("users", "", Role::Anon, WriteKind::Insert { body: &body, conflict: None }, false).unwrap_err()
    };
    let e = refused(r#"{"nope":1}"#);
    assert_eq!((e.status, e.code), (400, "PGRST204"));
    assert_eq!(e.message, "Could not find the 'nope' column of 'users' in the schema cache");
    assert!(
        refused(&format!(r#"{{"{}":1}}"#, "k".repeat(100_000))).message.len() < 256,
        "a name is not repeated whole"
    );
}

#[test]
fn an_upsert_merges_on_the_primary_key_or_on_conflict() {
    let ann = body(r#"{"id":1,"name":"Ann"}"#, None, true).unwrap();
    let merge =
        |q: &str, c| write_plan("users", q, Role::Service, WriteKind::Insert { body: &ann, conflict: Some(c) }, false);
    let p = merge("", Conflict::Merge).unwrap();
    assert!(
        p.sql.contains(
            " ON CONFLICT (\"id\") DO UPDATE SET \"id\" = EXCLUDED.\"id\", \"name\" = EXCLUDED.\"name\" \
             RETURNING (t1.xmax::pg_catalog.text OPERATOR(pg_catalog.=) '0') AS inserted)"
        ),
        "{}",
        p.sql
    );
    let p = merge("on_conflict=email", Conflict::Ignore).unwrap();
    assert!(p.sql.ends_with(" ON CONFLICT (\"email\") DO NOTHING"), "{}", p.sql);
    assert_eq!(merge("on_conflict=nope", Conflict::Merge).unwrap_err().code, "PGRST204");
    let e = write_plan(
        "wide",
        "",
        Role::Service,
        WriteKind::Insert { body: &body("{}", None, true).unwrap(), conflict: Some(Conflict::Merge) },
        false,
    )
    .unwrap_err();
    assert_eq!(e.code, "PGRST100", "no unique key to merge on");
}

#[test]
fn updates_and_deletes_need_a_filter_from_visitors() {
    let bo = body(r#"{"name":"Bo"}"#, None, false).unwrap();
    let update = |q: &str, role| write_plan("users", q, role, WriteKind::Update { body: &bo }, false);
    let p = update("id=eq.1", Role::Anon).unwrap();
    assert_eq!(
        p.sql,
        "UPDATE \"public\".\"users\" AS t1 SET \"name\" = x2.\"name\" \
         FROM pg_catalog.json_populate_record(NULL::\"public\".\"users\", $1) x2 WHERE t1.\"id\" = $2"
    );
    assert_eq!(update("", Role::Anon).unwrap_err().code, "21000");
    assert_eq!(update("", Role::Authenticated).unwrap_err().message, "UPDATE requires a WHERE clause");
    assert!(update("", Role::Service).is_ok(), "the server may update every row");
    assert_eq!(
        update("id=eq.1&limit=1", Role::Service).unwrap_err().code,
        "PGRST100",
        "a limit is refused, not ignored"
    );

    let delete = |q: &str, role| write_plan("users", q, role, WriteKind::Delete, true);
    let p = delete("id=eq.1&select=id", Role::Authenticated).unwrap();
    assert!(
        p.sql
            .starts_with("WITH w AS (DELETE FROM \"public\".\"users\" AS t1 WHERE t1.\"id\" = $1 RETURNING t1.\"id\", t1.\"name\", t1.\"email\", t1.\"data\", t1.\"manager_id\")"),
        "{}",
        p.sql
    );
    assert_eq!(delete("", Role::Anon).unwrap_err().message, "DELETE requires a WHERE clause");
    let nothing = write_plan(
        "users",
        "id=eq.1",
        Role::Anon,
        WriteKind::Update { body: &body("{}", None, false).unwrap() },
        false,
    )
    .unwrap();
    assert!(nothing.sql.contains("WHERE false"), "{}", nothing.sql);
}

#[test]
fn a_statement_counts_its_rows_only_where_its_tag_does_not_say_enough() {
    let two = body(r#"[{"id":1,"name":"Ann"},{"id":2}]"#, Some(&["id".into(), "name".into()]), true).unwrap();
    let query = parse_query("columns=id,name", &Limits::default()).unwrap();
    let sql = |conflict, missing_default, count, expected| {
        let kind = WriteKind::Insert { body: &two, conflict };
        let (schema, relation, query, role) = ("public", "users", &query, Role::Service);
        let representation = false;
        let write = Write { schema, relation, query, role, kind, representation, missing_default, count, expected };
        plan_write(&fixture(), &write, &PlanLimits::default()).unwrap().sql
    };
    let any = Expected::default();
    assert!(sql(None, false, true, any).starts_with("INSERT INTO "), "the tag says it");
    let number = "SELECT NULL::pg_catalog.int8 AS total, pg_catalog.to_json((SELECT pg_catalog.count(*) FROM w)) AS j";
    let nothing = "SELECT NULL::pg_catalog.int8 AS total, NULL::pg_catalog.json AS j";
    let groups = sql(None, true, false, any);
    assert!(groups.ends_with(nothing) && !groups.contains("RETURNING"), "{groups}");
    let groups = sql(None, true, true, any);
    assert!(groups.ends_with(number) && groups.matches(" RETURNING 1 AS one)").count() == 2, "{groups}");
    let merged = sql(Some(Conflict::Merge), false, false, any);
    assert!(merged.ends_with("FROM w WHERE w.inserted) AS total, NULL::pg_catalog.json AS j"), "{merged}");
    assert!(sql(Some(Conflict::Merge), false, true, any).ends_with("(SELECT pg_catalog.count(*) FROM w)) AS j"));
    let one = sql(None, false, false, Expected { one: true, ..any });
    assert!(one.starts_with("WITH w AS (INSERT INTO ") && one.contains(" RETURNING 1 AS one) SELECT "), "{one}");
    assert!(one.contains(" WHERE n.n <> 1 UNION ALL ") && one.ends_with(number), "{one}");
    let most = sql(None, false, false, Expected { at_most: Some(5), ..any });
    assert!(most.contains(" WHERE n.n > $2 UNION ALL ") && most.ends_with(number), "{most}");
}

#[test]
fn missing_default_writes_each_group_of_objects_with_its_own_keys() {
    let rows =
        body(r#"[{"id":1,"name":"Ann"},{"id":2},{"id":3,"name":"Cy"}]"#, Some(&["id".into(), "name".into()]), true)
            .unwrap();
    let query = parse_query("columns=id,name", &Limits::default()).unwrap();
    let write = |missing_default| Write {
        schema: "public",
        relation: "users",
        query: &query,
        role: Role::Service,
        kind: WriteKind::Insert { body: &rows, conflict: None },
        representation: true,
        missing_default,
        count: false,
        expected: Expected::default(),
    };
    let p = plan_write(&fixture(), &write(true), &PlanLimits::default()).unwrap();
    assert!(
        p.sql.starts_with("WITH w0 AS (INSERT INTO \"public\".\"users\" AS t1 (\"id\", \"name\") SELECT"),
        "{}",
        p.sql
    );
    assert!(
        p.sql.contains("w1 AS (INSERT INTO \"public\".\"users\" AS t1 (\"id\") SELECT x3.\"id\" FROM"),
        "{}",
        p.sql
    );
    assert!(p.sql.contains("w AS (SELECT * FROM w0 UNION ALL SELECT * FROM w1)"), "{}", p.sql);
    // The two bodies; the answer's objects are the rows themselves.
    let values: Vec<&Text> = p.params.iter().map(|p| &p.value).collect();
    assert_eq!(values.len(), 2);
    assert_eq!(*values[0], r#"[{"id":1,"name":"Ann"},{"id":3,"name":"Cy"}]"#);
    assert_eq!(*values[1], r#"[{"id":2}]"#);
    // Without it, one statement, the missing name null.
    let p = plan_write(&fixture(), &write(false), &PlanLimits::default()).unwrap();
    assert!(p.sql.starts_with("WITH w AS (INSERT"), "{}", p.sql);
    assert_eq!(p.params[0].value, Text::Body(rows.json.clone()));
    assert!(p.params[1..].iter().all(|p| !p.value.as_bytes().starts_with(b"[")));
    // A column that the table does not have, whether an object has it or not.
    let query = parse_query("columns=id,nope", &Limits::default()).unwrap();
    let rows = body(r#"[{"id":1},{"id":2}]"#, query.columns.as_deref(), true).unwrap();
    let kind = WriteKind::Insert { body: &rows, conflict: None };
    let e = plan_write(&fixture(), &Write { query: &query, kind, ..write(true) }, &PlanLimits::default()).unwrap_err();
    assert_eq!(e.code, "PGRST204");
}

#[test]
fn a_statement_has_a_longest_text() {
    let few = PlanLimits { max_sql: 1000, ..PlanLimits::default() };
    let query = parse_query(&format!("select={}", vec!["name"; 100].join(",")), &Limits::default()).unwrap();
    let read = Read { schema: "public", relation: "users", query: &query, count: Count::None, role: Role::Anon };
    assert!(plan_read(&fixture(), &read, &PlanLimits::default()).is_ok());
    let e = plan_read(&fixture(), &read, &few).unwrap_err();
    assert_eq!((e.status, e.code), (400, "PGRST100"), "{}", e.message);
    // Each set of keys repeats the columns, written and returned.
    let query = parse_query("columns=id,name,email,data", &Limits::default()).unwrap();
    let rows = body(r#"[{"id":1},{"name":"a"},{"email":"b"},{"data":1},{}]"#, query.columns.as_deref(), true).unwrap();
    for representation in [false, true] {
        let write = Write {
            schema: "public",
            relation: "users",
            query: &query,
            role: Role::Service,
            kind: WriteKind::Insert { body: &rows, conflict: None },
            representation,
            missing_default: true,
            count: false,
            expected: Expected::default(),
        };
        assert!(plan_write(&fixture(), &write, &PlanLimits::default()).is_ok());
        let short = PlanLimits { max_sql: 600, ..few };
        assert_eq!(plan_write(&fixture(), &write, &short).unwrap_err().code, "PGRST100");
    }
}
