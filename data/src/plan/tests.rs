use super::*;
use crate::parse::{Limits, parse_query};
use crate::schema::{ForeignKey, Relation};

const INT4: (u32, u32) = (23, 1007);
const TEXT: (u32, u32) = (25, 1009);
const JSONB: (u32, u32) = (3802, 3807);
const TEXTS: (u32, u32) = (1009, 0);
const TIMESTAMPTZ: (u32, u32) = (1184, 1185);

fn rel(name: &str, columns: &[(&str, (u32, u32))], unique: &[&[&str]]) -> Relation {
    Relation {
        schema: "public".into(),
        name: name.into(),
        columns: columns.iter().map(|(n, (t, a))| Column { name: (*n).into(), type_oid: *t, array_oid: *a }).collect(),
        unique: unique.iter().map(|u| u.iter().map(|c| (*c).to_owned()).collect()).collect(),
    }
}

fn fixture() -> Schema {
    let mut s = Schema::new();
    let mut add = |r: Relation| s.add_relation(r).unwrap_or_else(|| panic!("twice"));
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
    ] {
        assert!(s.add_foreign_key(ForeignKey {
            name: name.into(),
            from,
            from_columns: vec![from_column.into()],
            to,
            to_columns: vec!["id".into()],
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
    assert!(p.sql.starts_with("SELECT c.total, q.n, q.j FROM (SELECT NULL::pg_catalog.int8 AS total) c"), "{}", p.sql);
    assert!(
        p.sql.contains("SELECT t1.\"id\" AS c1, t1.\"name\" AS c2 FROM \"public\".\"users\" t1 WHERE t1.\"name\" = $3"),
        "{}",
        p.sql
    );
    assert!(p.sql.contains(" ORDER BY t1.\"id\" DESC NULLS LAST LIMIT 1000)"), "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.json_build_object($1, a2.c1, $2, a2.c2) AS j"), "{}", p.sql);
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
    assert!(p.sql.contains(" LIMIT 1000 OFFSET 20)"), "{}", p.sql);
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
        p.sql.matches("pg_catalog.json_agg(CASE WHEN x.s > 2621440 THEN _platform.data_api_embed_too_large()").count(),
        2
    );
    assert!(p.sql.contains("pg_catalog.sum(pg_catalog.pg_column_size(y.j)) OVER (ROWS UNBOUNDED PRECEDING)"));
    assert!(p.sql.contains("FROM \"public\".\"users\" t"), "{}", p.sql);
    assert!(p.sql.contains(" = a2.c2 LIMIT 1)"), "the author by posts.user_id, one row: {}", p.sql);
    assert!(p.sql.contains("EXISTS (SELECT 1 FROM \"public\".\"post_tags\" j"), "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.coalesce(e"), "{}", p.sql);
    // One-to-one through a unique key is an object.
    let p = plan("select=id,profiles(bio)");
    assert!(!p.sql.contains("json_agg"), "{}", p.sql);
    // A spread puts the columns of a to-one into the parent.
    let p = plan_on("posts", "select=title,...users(name)");
    assert!(p.sql.contains(" AS s1 FROM ("), "{}", p.sql);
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
    assert!(p.sql.starts_with("SELECT NULL::pg_catalog.int8 AS total, 1::pg_catalog.int8 AS n"), "{}", p.sql);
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
    assert!(p.sql.contains("t1.\"body\" @@ pg_catalog.to_tsquery($"), "{}", p.sql);
    assert!(p.sql.contains("t1.\"id\" IS DISTINCT FROM $"), "{}", p.sql);
    assert!(has(&p, "3", 23));
    // The key of `id` is $1; the filters' parameters follow.
    let p = plan("select=id&data->a->>b=eq.x&data->0=eq.1&not.or=(id.gt.1,name.is.null)");
    assert!(p.sql.contains("((t1.\"data\"->$2)->>$3) = $4"), "{}", p.sql);
    assert!(has(&p, "a", 25) && has(&p, "b", 25) && has(&p, "x", 25));
    assert!(has(&p, "0", 23) && has(&p, "1", 3802));
    assert!(p.sql.contains("NOT (t1.\"id\" > $"), "{}", p.sql);
}

#[test]
fn wide_rows_join_their_objects_past_fifty_pairs() {
    let p = plan_on("wide", "select=*");
    assert_eq!(p.sql.matches("pg_catalog.json_build_object(").count(), 2, "{}", p.sql);
    assert!(p.sql.contains("pg_catalog.left(("), "{}", p.sql);
    assert_eq!(p.params.len(), 60);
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
        ("users", "select=id,users(name)", 300, "PGRST201"),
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
