//! `postgres_changes` through the real listener, on a database that is set up as the node agent sets it up
//! (`changes.sql`, a copy of the agent's): who is told of which change, and in which words.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::sockets::{Client, Heard, LIMITS, Server};
use common::{SECRET, admin, admin_of, pg, platform, run_sql, straight_to};
use oxa_data::conn::Conn;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, timeout};

const ALICE: &str = "11111111-1111-4111-8111-111111111111";
const BOB: &str = "22222222-2222-4222-8222-222222222222";

/// Roles belong to all databases, so they are made by one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// A server with a database of its own.
struct Project {
    server: Server,
    /// Changes tables as the project's own programs do.
    sql: Conn<TcpStream>,
}

impl Project {
    /// `sql`: what a migration of the project's has made. The tables are in the publication after it.
    async fn start(name: &str, sql: &str) -> Option<Self> {
        let addr = pg()?;
        let database = format!("changes_{name}");
        let mut su = {
            let _one = ONE_AT_A_TIME.lock().await;
            let mut su = admin(&addr).await;
            run_sql(&mut su, &format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")).await;
            run_sql(&mut su, &format!("CREATE DATABASE {database}")).await;
            let mut su = admin_of(&addr, &database).await;
            platform(&mut su).await;
            run_sql(&mut su, include_str!("agent.sql")).await;
            run_sql(&mut su, include_str!("changes.sql")).await;
            su
        };
        run_sql(&mut su, sql).await;
        run_sql(
            &mut su,
            "DO $$ DECLARE t regclass; BEGIN FOR t IN SELECT oid FROM pg_class WHERE relkind IN ('r', 'p') \
                          AND NOT relispartition AND relnamespace = 'public'::regnamespace LOOP \
                          EXECUTE format('ALTER PUBLICATION supabase_realtime ADD TABLE %s', t); END LOOP; END $$",
        )
        .await;
        let server = Server::of(straight_to(&addr, &database), LIMITS).await;
        Some(Self { server, sql: su })
    }

    async fn does(&mut self, sql: &str) {
        run_sql(&mut self.sql, sql).await;
    }

    /// The number of a value that a query answers.
    async fn counts(&mut self, sql: &str) -> i64 {
        let value = self.sql.query_value(sql).await.unwrap().unwrap().unwrap();
        std::str::from_utf8(&value).unwrap().parse().unwrap()
    }

    /// Somebody in channel `room` who wants to hear of these changes and has heard that they do. `who`: a person's id,
    /// `anon`, or `server` for one who has the secret key.
    async fn listens(&self, who: &str, wanted: &Value) -> Client {
        let (mut client, said) = self.asks(who, wanted).await;
        assert_eq!(said, subscribed(), "{wanted}");
        client.hears_nothing().await;
        client
    }

    /// The same, and what they hear of it.
    async fn asks(&self, who: &str, wanted: &Value) -> (Client, Value) {
        let key = if who == "server" { SECRET } else { "pka" };
        let asked = self.server.asks(&format!("?apikey={key}&vsn=2.0.0"), "sec-websocket-version: 13\r\n").await;
        let mut client = asked.unwrap_or_else(|(status, why)| panic!("{status} {why}"));
        let mut join = json!({ "config": { "postgres_changes": wanted } });
        if !matches!(who, "server" | "anon") {
            join["access_token"] = json!(self.server.signer.token_of("a", who, "{}"));
        }
        let answer = client.joins("room", join).await;
        let numbered = answer["response"]["postgres_changes"].as_array().unwrap();
        assert_eq!((&answer["status"], numbered.len()), (&json!("ok"), wanted.as_array().unwrap().len()), "{answer}");
        for (asked, answered) in wanted.as_array().unwrap().iter().zip(numbered) {
            let mut with_id = asked.clone();
            with_id["id"] = answered["id"].clone();
            assert_eq!((answered, answered["id"].is_u64()), (&with_id, true));
        }
        let said = told(&mut client).await;
        assert_eq!(said["event"], "system", "{said}");
        (client, said["payload"].clone())
    }
}

fn system(status: &str, message: &str) -> Value {
    json!({ "extension": "postgres_changes", "status": status, "message": message, "channel": "room" })
}

fn subscribed() -> Value {
    system("ok", "Subscribed to PostgreSQL")
}

/// The next message, by the names of its parts.
async fn told(client: &mut Client) -> Value {
    match timeout(Duration::from_secs(20), client.reads()).await.expect("something is said").unwrap() {
        Heard::Text(said) => {
            assert_eq!((said[2].as_str(), said[1].as_str()), (Some("realtime:room"), None), "{said}");
            json!({ "event": said[3], "payload": said[4] })
        }
        other => panic!("{other:?}"),
    }
}

/// The next change: what kind it is, and the row. Its time has been looked at.
async fn change(client: &mut Client) -> (String, Value) {
    let said = told(client).await;
    assert_eq!(said["event"], "postgres_changes", "{said}");
    let data = &said["payload"]["data"];
    let at = data["commit_timestamp"].as_str().unwrap();
    assert!(at.len() == 24 && at.starts_with("20") && at.ends_with('Z') && at.as_bytes()[19] == b'.', "{at}");
    let row = if data["type"] == "DELETE" { &data["old_record"] } else { &data["record"] };
    (data["type"].as_str().unwrap().to_owned(), row.clone())
}

/// The ids of the rows that somebody is told of until one with the id 0 comes, which everybody hears of.
async fn ids(client: &mut Client) -> Vec<i64> {
    let mut ids = Vec::new();
    loop {
        match change(client).await.1["id"].as_i64().unwrap() {
            0 => return ids,
            id => ids.push(id),
        }
    }
}

const NEWS: &str = "CREATE TABLE news (id bigint PRIMARY KEY, title text, at date)";

/// Each word of it is what Supabase's server sends.
#[tokio::test]
async fn what_a_change_says() {
    let Some(mut project) = Project::start("says", NEWS).await else { return };
    let all = json!([{ "event": "*", "schema": "public", "table": "news" }]);
    let mut client = project.listens("anon", &all).await;
    let columns = json!([{ "name": "id", "type": "int8" }, { "name": "title", "type": "text" }, { "name": "at", "type": "date" }]);
    for (sql, kind, record, old) in [
        (
            "INSERT INTO news VALUES (1, 'é \"x\"', '2026-12-28')",
            "INSERT",
            json!({ "id": 1, "title": "é \"x\"", "at": "2026-12-28" }),
            Value::Null,
        ),
        (
            "UPDATE news SET title = NULL",
            "UPDATE",
            json!({ "id": 1, "title": null, "at": "2026-12-28" }),
            json!({ "id": 1 }),
        ),
        ("UPDATE news SET id = 2", "UPDATE", json!({ "id": 2, "title": null, "at": "2026-12-28" }), json!({ "id": 1 })),
        ("DELETE FROM news", "DELETE", Value::Null, json!({ "id": 2 })),
    ] {
        project.does(sql).await;
        let mut said = told(&mut client).await;
        assert_eq!(said["event"], "postgres_changes", "{said}");
        let mut data = said["payload"]["data"].take();
        assert!(said["payload"]["ids"][0].is_u64() && data["commit_timestamp"].is_string(), "{sql}: {said} {data}");
        data["commit_timestamp"].take();
        let mut expected = json!({ "schema": "public", "table": "news", "commit_timestamp": null, "type": kind,
                                   "columns": columns, "errors": null });
        for (name, row) in [("record", record), ("old_record", old)] {
            if !row.is_null() {
                expected[name] = row;
            }
        }
        assert_eq!(data, expected, "{sql}");
    }
}

/// A row is told to those who would see it if they asked for it.
#[tokio::test]
async fn everybody_is_told_what_they_may_read() {
    let sql = "
        CREATE TABLE notes (id bigint PRIMARY KEY, owner uuid, title text, secret text);
        ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own ON notes FOR SELECT TO authenticated USING ((SELECT auth.uid()) = owner OR id = 0);
        CREATE POLICY open ON notes FOR SELECT TO anon USING (title LIKE 'open%' OR id = 0);
        REVOKE SELECT ON notes FROM anon; GRANT SELECT (id, title) ON notes TO anon;
        CREATE TABLE closed (id bigint PRIMARY KEY, title text); REVOKE ALL ON closed FROM anon, authenticated";
    let Some(mut project) = Project::start("rights", sql).await else { return };
    let notes = json!([{ "event": "*", "schema": "public", "table": "notes" }]);
    let mut clients = Vec::new();
    for who in [ALICE, BOB, "anon", "server"] {
        clients.push(project.listens(who, &notes).await);
    }
    // Two of the same person, in two sockets.
    clients.push(project.listens(ALICE, &notes).await);
    project
        .does(&format!(
            "INSERT INTO notes VALUES (1, '{ALICE}', 'mine', 's'), (2, '{BOB}', 'open to all', 's'), (3, NULL, 'x', 's')"
        ))
        .await;
    // It is Bob's from now on: he is told of the update, and Alice of nothing.
    project.does(&format!("UPDATE notes SET owner = '{BOB}' WHERE id = 1")).await;
    project.does("INSERT INTO notes VALUES (0, NULL, 'last', 's')").await;
    let mut heard = Vec::new();
    for client in &mut clients {
        heard.push(ids(client).await);
    }
    // The insert and the update of row 1 may have come together. Then it was Bob's at once.
    let without_one = |ids: &[i64]| ids.iter().copied().filter(|id| *id != 1).collect::<Vec<_>>();
    assert_eq!(
        heard.iter().map(|ids| without_one(ids)).collect::<Vec<_>>(),
        [vec![], vec![2], vec![2], vec![2, 3], vec![]]
    );
    assert!(heard[1].contains(&1) && !heard[2].contains(&1) && heard[3].contains(&1), "{heard:?}");

    // Whoever may read some columns is told of these alone.
    project.does("UPDATE notes SET secret = 't' WHERE id = 2").await;
    assert_eq!(change(&mut clients[2]).await.1, json!({ "id": 2, "title": "open to all" }));
    assert_eq!(change(&mut clients[1]).await.1["secret"], "t");
    // And whoever may read none hears so.
    let (_, said) = project.asks(ALICE, &json!([{ "event": "*", "schema": "public", "table": "closed" }])).await;
    assert_eq!(said["status"], "error");
    assert!(said["message"].as_str().unwrap().contains("permission denied for table public.closed"), "{said}");
}

#[tokio::test]
async fn what_the_filters_mean() {
    let sql = "
        CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
        CREATE TABLE things (id bigint PRIMARY KEY, name text, nick extensions.citext, price numeric, open boolean,
                             mood mood, at timestamptz)";
    let Some(mut project) = Project::start("filters", sql).await else { return };
    let rows = "(1, 'pen', 'Pen', 1.50, true, 'sad', '2026-01-01Z'), (2, 'a, \"b\"', 'X', 10, false, 'ok', '2026-06-01Z'), \
                (3, NULL, NULL, NULL, NULL, 'happy', NULL), (4, 'pencil', 'PENCIL', 9.99, NULL, NULL, '2027-01-01Z')";
    let cases: [(&str, &[i64]); 31] = [
        ("id=eq.2", &[2]),
        ("id=neq.2", &[1, 3, 4]),
        ("id=lt.3", &[1, 2]),
        ("id=lte.3", &[1, 2, 3]),
        ("price=gt.9.99", &[2]),
        ("price=gte.9.99", &[2, 4]),
        ("price=eq.1.5", &[1]),
        ("id=in.(1,4,9)", &[1, 4]),
        ("id=not.in.(1,4,9)", &[2, 3]),
        ("name=in.(pen,\"a, \\\"b\\\"\")", &[1, 2]),
        ("name=eq.\"a, \\\"b\\\"\"", &[2]),
        ("name=like.pen%", &[1, 4]),
        ("name=not.like.pen%", &[2]),
        ("name=ilike.PEN_IL", &[4]),
        ("name=match.^pen(cil)?$", &[1, 4]),
        ("name=imatch.^PENC", &[4]),
        ("name=is.null", &[3]),
        ("name=not.is.null", &[1, 2, 4]),
        ("open=is.true", &[1]),
        ("open=not.is.true", &[2, 3, 4]),
        ("open=eq.false", &[2]),
        ("name=isdistinct.pen", &[2, 3, 4]),
        ("name=neq.pen", &[2, 4]),
        ("nick=eq.pencil", &[4]),
        ("nick=like.pen%", &[1, 4]),
        ("mood=gt.sad", &[2, 3]),
        ("mood=in.(sad,happy)", &[1, 3]),
        ("at=lt.2026-06-01T00:00:01Z", &[1, 2]),
        ("id=gt.1,name=like.%e%", &[4]),
        ("id=gte.1,id=lte.4,id=neq.2,price=lt.5", &[1]),
        ("name=eq.nobody", &[]),
    ];
    let wanted: Vec<Value> = cases
        .iter()
        .map(|(filter, _)| json!({ "event": "INSERT", "schema": "public", "table": "things", "filter": filter }))
        .chain([json!({ "event": "INSERT", "schema": "public", "table": "things", "filter": "id=eq.0" })])
        .collect();
    let mut client = project.listens("anon", &Value::Array(wanted.clone())).await;
    // One socket hears each change once, with the numbers of all parameters that mean it.
    let numbers: Vec<u64> = wanted.iter().map(number).collect();
    project.does(&format!("INSERT INTO things VALUES {rows}; INSERT INTO things VALUES (0)")).await;
    let mut heard: BTreeMap<u64, Vec<i64>> = BTreeMap::new();
    loop {
        let said = told(&mut client).await;
        let id = said["payload"]["data"]["record"]["id"].as_i64().unwrap();
        for number in said["payload"]["ids"].as_array().unwrap() {
            heard.entry(number.as_u64().unwrap()).or_default().push(id);
        }
        if id == 0 {
            break;
        }
    }
    let mut wrong = Vec::new();
    for ((filter, expected), number) in cases.iter().zip(&numbers) {
        let heard: Vec<i64> = heard.remove(number).unwrap_or_default().into_iter().filter(|id| *id != 0).collect();
        if heard != *expected {
            wrong.push(format!("{filter}: {heard:?}, not {expected:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // Of a deleted row only the key is known. What looks at something else hears of none.
    let of = |filter: &str| json!([{ "event": "DELETE", "schema": "public", "table": "things", "filter": filter }]);
    let mut by_key = project.listens("anon", &of("id=in.(0,2)")).await;
    let mut by_name = project.listens("anon", &of("name=eq.pen")).await;
    project.does("DELETE FROM things WHERE id > 0; DELETE FROM things").await;
    assert_eq!(ids(&mut by_key).await, [2]);
    by_name.hears_nothing().await;
}

/// The number that the server gives a parameter.
fn number(wanted: &Value) -> u64 {
    let hash = ring::digest::digest(&ring::digest::SHA256, wanted.to_string().as_bytes());
    u64::from(u32::from_be_bytes(*hash.as_ref().first_chunk().unwrap()) >> 1)
}

#[tokio::test]
async fn what_cannot_be_followed_is_said() {
    let sql = "CREATE TABLE news (id bigint PRIMARY KEY, title text, tags text[], doc json);
               CREATE TABLE bare (title text); CREATE SCHEMA hidden; CREATE TABLE hidden.x (id int PRIMARY KEY);
               ALTER PUBLICATION supabase_realtime ADD TABLE hidden.x";
    let Some(mut project) = Project::start("wrong", sql).await else { return };
    let of = |table: &str, filter: &str| json!({ "event": "*", "schema": "public", "table": table, "filter": filter });
    let mut wrong = Vec::new();
    for (wanted, why) in [
        (
            json!({ "event": "*", "schema": "public", "table": "nothing" }),
            "Please check Realtime is enabled for the given",
        ),
        (json!({ "event": "*", "schema": "public", "table": "bare" }), "public.bare has no primary key"),
        (json!({ "event": "*", "schema": "hidden", "table": "x" }), "the schema of hidden.x is not exposed"),
        (json!({ "event": "*" }), "No subscription params provided"),
        (of("news", "nobody=eq.1"), "invalid column for filter nobody"),
        (of("news", "id=eq.one"), "invalid input syntax for type bigint: \"one\""),
        (of("news", "id=in.(1,2,x)"), "invalid input syntax for type bigint: \"x\""),
        (of("news", "id=like.1%"), "operator like requires a text-compatible column type, got int8"),
        (of("news", "title=match.a("), "invalid regular expression for match filter: invalid regular expression"),
        (of("news", "title=is.true"), "is true filter requires a boolean column, got text"),
        (of("news", "tags=eq.{a}"), "operator eq cannot compare tags"),
        (of("news", "doc=eq.{}"), "operator does not exist: json"),
        (of("news", "title"), "Error parsing `filter` params"),
        (
            json!({ "event": "*", "schema": "public", "table": "news", "select": ["no"] }),
            "invalid column for select no",
        ),
    ] {
        let (mut client, said) = project.asks("anon", &json!([wanted])).await;
        if said["status"] != "error" || !said["message"].as_str().unwrap().contains(why) {
            wrong.push(format!("{wanted}: {said}, not {why}"));
        }
        client.hears_nothing().await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // One that is wrong is all: the others of the channel are not told either.
    let news = json!({ "event": "*", "schema": "public", "table": "news" });
    let (mut client, said) = project.asks("anon", &json!([news, of("news", "id=eq.x")])).await;
    assert_eq!(said["status"], "error", "{said}");
    // A channel that wants none, or says it in another way, is an ordinary one.
    for none in [json!([]), Value::Null] {
        let mut plain = project.server.socket("2.0.0").await;
        let answer = plain.joins("room", json!({ "config": { "postgres_changes": none } })).await;
        assert_eq!(answer["response"], json!({ "postgres_changes": [] }));
        plain.hears_nothing().await;
    }
    for bad in [json!({}), json!([1]), json!("x"), Value::Array(vec![news.clone(); 101])] {
        let answer =
            project.server.socket("2.0.0").await.joins("room", json!({ "config": { "postgres_changes": bad } })).await;
        assert_eq!(answer["status"], "error");
        assert!(answer["response"]["reason"].as_str().unwrap().starts_with("InvalidJoinPayload: "), "{answer}");
    }
    project.does("INSERT INTO news VALUES (1)").await;
    sleep(Duration::from_millis(500)).await;
    client.hears_nothing().await;

    // What was wrong is right as soon as the table is.
    let (mut early, said) =
        project.asks("anon", &json!([{ "event": "*", "schema": "public", "table": "later" }])).await;
    assert_eq!(said["status"], "error");
    project.does("CREATE TABLE later (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE later").await;
    assert_eq!(told(&mut early).await, json!({ "event": "system", "payload": subscribed() }));
    project.does("INSERT INTO later VALUES (5)").await;
    assert_eq!(change(&mut early).await, ("INSERT".to_owned(), json!({ "id": 5 })));
}

/// All tables of a schema or some columns of one, and the same rows in partitions.
#[tokio::test]
async fn which_tables_and_columns() {
    let sql = "CREATE TABLE a (id int PRIMARY KEY, x int); CREATE TABLE \"B c\" (id int PRIMARY KEY, \"y\"\"z\" int);
               CREATE TABLE parts (id int, day date, x int, PRIMARY KEY (day, id)) PARTITION BY RANGE (day);
               CREATE TABLE parts_1 PARTITION OF parts FOR VALUES FROM ('2026-01-01') TO ('2027-01-01')";
    let Some(mut project) = Project::start("which", sql).await else { return };
    let mut all = project.listens("anon", &json!([{ "event": "INSERT", "schema": "public" }])).await;
    let some = json!([{ "event": "*", "schema": "public", "table": "parts", "select": ["x"] }]);
    let mut some = project.listens("anon", &some).await;
    project.does("INSERT INTO a VALUES (1, 2)").await;
    assert_eq!(change(&mut all).await.1, json!({ "id": 1, "x": 2 }));
    project.does("INSERT INTO \"B c\" VALUES (1, 2)").await;
    assert_eq!(change(&mut all).await.1, json!({ "id": 1, "y\"z": 2 }));
    project.does("INSERT INTO parts VALUES (1, '2026-05-01', 3)").await;
    assert_eq!(change(&mut all).await.1, json!({ "id": 1, "day": "2026-05-01", "x": 3 }));
    let said = told(&mut some).await["payload"]["data"].take();
    assert_eq!(said["table"], "parts");
    assert_eq!((said["columns"].as_array().unwrap().len(), &said["record"]["x"]), (3, &json!(3)), "the key comes too");
    // A table that is new is one of the schema's as soon as it is published.
    project.does("CREATE TABLE d (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE d").await;
    let until = Instant::now() + Duration::from_secs(10);
    let mut n = 0;
    loop {
        n += 1;
        project.does(&format!("INSERT INTO d VALUES ({n})")).await;
        if let Ok(said) = timeout(Duration::from_millis(500), all.reads()).await {
            assert!(matches!(said.unwrap(), Heard::Text(said) if said[4]["data"]["table"] == "d"));
            break;
        }
        assert!(Instant::now() < until, "nobody hears of the new table");
    }
}

/// A large load is told in its order, as much of it as the database notes; and whoever listens hears of the rest that
/// there is some.
#[tokio::test]
async fn a_large_load_is_told_and_what_is_left_out_is_said() {
    let Some(mut project) = Project::start("load", NEWS).await else { return };
    let news = json!([{ "event": "INSERT", "schema": "public", "table": "news" }]);
    let mut client = project.listens("anon", &news).await;
    project.does("INSERT INTO news SELECT n, 'title ' || n FROM generate_series(1, 3000) n").await;
    let began = Instant::now();
    for n in 1..=3000 {
        assert_eq!(change(&mut client).await.1["id"], n);
    }
    assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());

    // More than ten thousand at once: those that were noted are told, and that there were more. Then it goes on.
    project.does("INSERT INTO news SELECT n FROM generate_series(10001, 30000) n").await;
    let (mut ids, mut said) = (Vec::new(), Vec::new());
    while ids.last() != Some(&40_000) {
        let one = told(&mut client).await;
        if one["event"] == "system" {
            said.push(one["payload"].clone());
        } else {
            ids.push(one["payload"]["data"]["record"]["id"].as_i64().unwrap());
        }
        if ids.len() == 10_000 && one["event"] != "system" {
            project.does("INSERT INTO news VALUES (40000)").await;
        }
    }
    assert!(ids.iter().copied().take(10_000).eq(10_001..=20_000));
    // A hundred more may be noted with each look at the notes while the statement runs.
    assert!(ids.is_sorted() && ids.len() < 11_000, "{}", ids.len());
    let left_out = "Some changes of public.news were left out. Read what you show of it again.";
    if said.is_empty() {
        said.push(told(&mut client).await["payload"].take());
    }
    assert!(said.iter().all(|one| *one == system("error", left_out)), "{said:?}");
}

/// Hundreds who each see their own rows, and one who takes nothing.
#[tokio::test]
async fn many_people_at_once() {
    let sql = "CREATE TABLE notes (id bigint PRIMARY KEY, owner uuid, title text);
               ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
               CREATE POLICY own ON notes FOR SELECT USING ((SELECT auth.uid()) = owner OR id = 0)";
    let Some(mut project) = Project::start("many", sql).await else { return };
    let notes = json!([{ "event": "*", "schema": "public", "table": "notes" }]);
    let person = |n: usize| format!("00000000-0000-4000-8000-{n:012}");
    let mut clients = Vec::new();
    for n in 1..=60 {
        clients.push(project.listens(&person(n), &notes).await);
    }
    let sql = "INSERT INTO notes SELECT n * 100 + r, format('00000000-0000-4000-8000-%s', lpad(n::text, 12, '0'))::uuid, \
               repeat('x', 100) FROM generate_series(1, 60) n, generate_series(1, 20) r ORDER BY r, n";
    project.does(sql).await;
    project.does("INSERT INTO notes VALUES (0)").await;
    for (n, client) in (1_i64..).zip(&mut clients) {
        assert_eq!(ids(client).await, (1..=20).map(|r| n * 100 + r).collect::<Vec<_>>(), "{n}");
    }
}

/// Bytes are said as their digits, in a row and in a key, as Supabase's server says them.
#[tokio::test]
async fn bytes_are_said_as_digits() {
    let sql = "CREATE TABLE files (id bytea PRIMARY KEY, body bytea, parts bytea[])";
    let Some(mut project) = Project::start("bytes", sql).await else { return };
    let mut client = project.listens("anon", &json!([{ "event": "*", "schema": "public", "table": "files" }])).await;
    project.does("INSERT INTO files VALUES ('\\x00ff', '', '{\"\\\\x0a\"}')").await;
    assert_eq!(change(&mut client).await, ("INSERT".into(), json!({ "id": "00ff", "body": "", "parts": ["\\x0a"] })));
    project.does("UPDATE files SET body = 'ab' || decode(repeat('00', 200000), 'hex')").await;
    let said = told(&mut client).await["payload"]["data"].take();
    assert_eq!(said["record"], json!({ "id": "00ff", "parts": ["\\x0a"] }), "too large: its small values");
    assert_eq!(said["old_record"], json!({ "id": "00ff" }));
    project.does("DELETE FROM files").await;
    assert_eq!(change(&mut client).await, ("DELETE".into(), json!({ "id": "00ff" })));
}

/// Values of any size are in a table. A row that is too large comes with its small values.
#[tokio::test]
async fn a_large_row() {
    let Some(mut project) = Project::start("large", NEWS).await else { return };
    let mut client = project.listens("anon", &json!([{ "event": "*", "schema": "public", "table": "news" }])).await;
    // One is stored in little room, and is large all the same.
    for title in ["repeat('x', 200000)", "(SELECT string_agg(md5(n::text), '') FROM generate_series(1, 9000) n)"] {
        project.does(&format!("INSERT INTO news VALUES (1, {title}, '2026-12-28')")).await;
        let said = told(&mut client).await["payload"]["data"].take();
        assert_eq!(said["errors"], json!(["Error 413: Payload Too Large"]));
        assert_eq!(said["record"], json!({ "id": 1, "at": "2026-12-28" }));
        project.does("DELETE FROM news").await;
        assert_eq!(change(&mut client).await.0, "DELETE");
    }
    // A hundred of just below that size are more than comes back at once.
    project.does("INSERT INTO news SELECT n, repeat('x', 100000) FROM generate_series(1, 60) n").await;
    for n in 1..=60 {
        let (_, row) = change(&mut client).await;
        assert_eq!((&row["id"], row["title"].as_str().unwrap().len()), (&json!(n), 100_000));
    }
}

/// A client that has a new token is another person from then on, and one whose session ends hears of nothing.
#[tokio::test]
async fn a_new_token_is_another_person() {
    let sql = "CREATE TABLE notes (id bigint PRIMARY KEY, owner uuid);
               ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
               CREATE POLICY own ON notes FOR SELECT USING ((SELECT auth.uid()) = owner OR id = 0)";
    let Some(mut project) = Project::start("token", sql).await else { return };
    let mut client = project.listens(ALICE, &json!([{ "event": "*", "schema": "public", "table": "notes" }])).await;
    project.does(&format!("INSERT INTO notes VALUES (1, '{ALICE}'), (2, '{BOB}'), (0, NULL)")).await;
    assert_eq!(ids(&mut client).await, [1]);
    let token = project.server.signer.token_of("a", BOB, "{}");
    client.says("2", "realtime:room", "access_token", json!({ "access_token": token })).await;
    assert_eq!(told(&mut client).await["payload"], subscribed());
    project.does(&format!("DELETE FROM notes; INSERT INTO notes VALUES (3, '{ALICE}'), (4, '{BOB}'), (0, NULL)")).await;
    let mut heard = Vec::new();
    while heard.last() != Some(&json!({ "id": 0 })) {
        let (kind, row) = change(&mut client).await;
        if kind == "INSERT" {
            heard.push(json!({ "id": row["id"] }));
        }
    }
    assert_eq!(heard, [json!({ "id": 4 }), json!({ "id": 0 })]);
}

/// A pattern may take for ever. Whoever sends one hears so, and the others wait a moment at most.
#[tokio::test]
async fn a_slow_pattern_is_given_up() {
    let Some(mut project) = Project::start("slow", NEWS).await else { return };
    let of = |filter: &str| json!([{ "event": "INSERT", "schema": "public", "table": "news", "filter": filter }]);
    let mut others = project.listens("anon", &of("title=match.^x")).await;
    let slow = "title=match.^(x*)(x*)(x*)(x*)(x*)(x*)y\\1\\2\\3\\4\\5\\6$";
    let mut slow = project.listens("anon", &of(slow)).await;
    let began = Instant::now();
    project.does("INSERT INTO news VALUES (1, repeat('x', 400) || 'y')").await;
    assert_eq!(change(&mut others).await.1["id"], 1);
    assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    let said = told(&mut slow).await["payload"].take();
    assert_eq!(said["status"], "error", "{said}");
    assert!(said["message"].as_str().unwrap().ends_with("it takes too long to look for this pattern"), "{said}");
    let began = Instant::now();
    project.does("INSERT INTO news VALUES (2, repeat('x', 400) || 'y')").await;
    assert_eq!(change(&mut others).await.1["id"], 2);
    assert!(began.elapsed() < Duration::from_secs(3), "nobody asks for it any more: {:?}", began.elapsed());
}

/// The database goes away and comes back: whoever listens is told again, and hears if something may be missing.
#[tokio::test]
async fn a_database_that_goes_away() {
    let Some(mut project) = Project::start("away", NEWS).await else { return };
    let mut client = project.listens("anon", &json!([{ "event": "*", "schema": "public", "table": "news" }])).await;
    let ends = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity \
                WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'";
    for n in 1..=5 {
        assert!(project.counts(ends).await > 0);
        project.does(&format!("INSERT INTO news VALUES ({n})")).await;
        loop {
            let said = told(&mut client).await;
            if said["event"] == "postgres_changes" {
                assert_eq!(said["payload"]["data"]["record"]["id"], n);
                break;
            }
            assert!(said["payload"]["message"].as_str().unwrap().contains("were left out"), "{said}");
        }
    }
}

/// An agent that is older than realtime has not made what this asks for.
#[tokio::test]
async fn a_database_that_is_not_ready() {
    let Some(mut project) = Project::start("early", NEWS).await else { return };
    project.does("DROP FUNCTION _platform.changes_tables()").await;
    let news = json!([{ "event": "*", "schema": "public", "table": "news" }]);
    let (mut client, said) = project.asks("anon", &news).await;
    assert_eq!(said["status"], "error");
    assert!(said["message"].as_str().unwrap().contains("the database cannot tell them now"), "{said}");
    {
        // It is about roles too, which all databases here have together.
        let _one = ONE_AT_A_TIME.lock().await;
        project.does(include_str!("changes.sql")).await;
    }
    assert_eq!(told(&mut client).await["payload"], subscribed());
    project.does("INSERT INTO news VALUES (1)").await;
    assert_eq!(change(&mut client).await.1["id"], 1);
}

/// While nobody listens nothing is noted and nothing is held.
#[tokio::test]
async fn nobody_listens() {
    let Some(mut project) = Project::start("nobody", NEWS).await else { return };
    let news = json!([{ "event": "*", "schema": "public", "table": "news" }]);
    let mut client = project.listens("anon", &news).await;
    project.does("INSERT INTO news VALUES (1)").await;
    change(&mut client).await;
    drop(client);
    // Whoever comes back within a moment is told at once.
    let mut client = project.listens("anon", &news).await;
    project.does("INSERT INTO news VALUES (2)").await;
    assert_eq!(change(&mut client).await.1["id"], 2);
    client.says("9", "realtime:room", "phx_leave", json!({})).await;
    client.hears().await;
    client.hears().await;
    let until = Instant::now() + Duration::from_secs(20);
    let listened = "SELECT count(*) FROM pg_class c WHERE c.relname LIKE 'listened\\_%' \
                    AND to_timestamp(pg_sequence_last_value(c.oid)::float8) > now()";
    while project.counts(listened).await > 0 {
        assert!(Instant::now() < until, "the database still notes what changes");
        sleep(Duration::from_millis(200)).await;
    }
    project.does("INSERT INTO news VALUES (3)").await;
    assert_eq!(project.counts("SELECT count(*) FROM _platform.changes").await, 0);
    client.hears_nothing().await;
    drop(client);
    project.server.is_empty().await;
}
