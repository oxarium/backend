//! Private channels and messages from the database, through the real listener, on a database that is set up as the node
//! agent sets it up (`messages.sql`, a copy of the agent's): who may be in a channel, what they may do there, and what
//! they hear of `realtime.send`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::project::{ALICE, BOB, Project};
use common::sockets::{Client, Heard, TEXT, joined, why};
use common::{SECRET, snapshot};
use oxa_data::snapshot::Routes;
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

/// Everybody hears what is sent on `stage`, those who signed in see who is there, and Alice alone says something. In
/// `lobby` those who signed in see each other, and nobody hears anything. Whoever signed in has a channel of their own.
/// The policies of two topics never answer.
const POLICIES: &str = "
    CREATE FUNCTION is_alice() RETURNS boolean LANGUAGE sql STABLE RETURN (SELECT auth.uid()) = '11111111-1111-4111-8111-111111111111';
    CREATE POLICY stage_hears ON realtime.messages FOR SELECT USING (realtime.topic() = 'stage' AND extension = 'broadcast');
    CREATE POLICY signed_in_see ON realtime.messages FOR SELECT TO authenticated
        USING (realtime.topic() IN ('stage', 'lobby') AND extension = 'presence');
    CREATE POLICY stage_speaks ON realtime.messages FOR INSERT TO authenticated
        WITH CHECK (realtime.topic() = 'stage' AND is_alice());
    CREATE POLICY lobby_tracks ON realtime.messages FOR INSERT TO authenticated
        WITH CHECK (realtime.topic() = 'lobby' AND extension = 'presence');
    CREATE POLICY own_reads ON realtime.messages FOR SELECT TO authenticated
        USING (realtime.topic() = 'user:' || (SELECT auth.uid()));
    CREATE POLICY own_writes ON realtime.messages FOR INSERT TO authenticated
        WITH CHECK (realtime.topic() = 'user:' || (SELECT auth.uid()));
    CREATE FUNCTION fails(topic text) RETURNS boolean LANGUAGE plpgsql AS $$BEGIN
        IF topic = 'broken' THEN RAISE EXCEPTION 'a secret of the project'; END IF;
        IF topic = 'slow' THEN PERFORM pg_sleep(30); END IF;
        RETURN false;
    END$$;
    CREATE POLICY fails_to_read ON realtime.messages FOR SELECT USING (fails(realtime.topic()));
    CREATE POLICY fails_to_write ON realtime.messages FOR INSERT WITH CHECK (fails(realtime.topic()))";

fn private(presence: bool) -> Value {
    json!({ "private": true, "broadcast": { "ack": true, "self": false }, "presence": { "enabled": presence, "key": "" } })
}

impl Project {
    /// What somebody hears who joins a channel.
    async fn joins(&self, who: &str, topic: &str, config: Value) -> (Client, Value) {
        let (mut client, join) = self.comes(who, "2.0.0", config).await;
        let answer = client.joins(topic, join).await;
        (client, answer)
    }

    /// Somebody who is in a private channel, and has heard no more than that.
    async fn is_in(&self, who: &str, topic: &str) -> Client {
        let (mut client, answer) = self.joins(who, topic, private(false)).await;
        assert_eq!(answer, joined(), "{who} in {topic}");
        client.hears_nothing().await;
        client
    }
}

/// What an app has sent, however it is written: its event, its payload, and by what the database knows it.
fn app(heard: Heard) -> (String, Value, Value) {
    match heard {
        Heard::Text(mut text) => {
            assert_eq!((&text[3], &text[4]["type"]), (&json!("broadcast"), &json!("broadcast")), "{text}");
            let mut said = text[4].take();
            (said["event"].as_str().unwrap().to_owned(), said["payload"].take(), said["meta"]["id"].take())
        }
        Heard::Binary(bytes) => {
            let [4, topic, event, meta, json, rest @ ..] = &bytes[..] else { panic!("{bytes:?}") };
            let (_, rest) = rest.split_at(usize::from(*topic));
            let (event, rest) = rest.split_at(usize::from(*event));
            let (meta, body) = rest.split_at(usize::from(*meta));
            let body = if *json == 1 { serde_json::from_slice(body).unwrap() } else { json!(body) };
            let meta: Value = if meta.is_empty() { Value::Null } else { serde_json::from_slice(meta).unwrap() };
            (std::str::from_utf8(event).unwrap().to_owned(), body, meta["id"].clone())
        }
        other => panic!("{other:?}"),
    }
}

fn says(event: &str, payload: Value) -> Value {
    json!({ "type": "broadcast", "event": event, "payload": payload })
}

fn answered(status: &str, response: Value) -> Value {
    json!({ "status": status, "response": response })
}

/// The answer to what a client has said.
async fn answer(client: &mut Client) -> Value {
    let mut said = client.text().await;
    assert_eq!(said[3], "phx_reply", "{said}");
    said[4].take()
}

fn refused(topic: &str) -> String {
    format!("Unauthorized: You do not have permissions to read from this Channel topic: {topic}")
}

#[tokio::test]
async fn the_policies_say_who_joins() {
    let Some(project) = Project::start("joins", POLICIES).await else { return };
    let alices = &*format!("user:{ALICE}");
    for (who, topic, presence, may) in [
        ("anon", "stage", false, true),
        (BOB, "stage", false, true),
        (ALICE, alices, false, true),
        (BOB, alices, false, false),
        ("anon", alices, false, false),
        // Whoever has the secret key is not asked for.
        ("server", alices, false, true),
        // It is enough to see who is there, but one has to ask for it.
        (ALICE, "lobby", true, true),
        (ALICE, "lobby", false, false),
        ("anon", "lobby", true, false),
        // What a policy says when it fails is the project's own affair.
        ("anon", "broken", false, false),
        (ALICE, "nowhere", true, false),
    ] {
        let (mut client, answer) = project.joins(who, topic, private(presence)).await;
        if may {
            assert_eq!(answer, joined(), "{who} in {topic}");
            if presence {
                assert_eq!(client.text().await[3], "presence_state", "{who} in {topic}");
            }
        } else {
            assert_eq!(why(&answer), refused(topic), "{who} in {topic}");
        }
        client.hears_nothing().await;
    }
    // A public channel of that name is another one, and open to everybody.
    let (_client, said) = project.joins("anon", alices, json!({})).await;
    assert_eq!(said, joined());
    // One that takes too long is given up.
    let (mut client, join) = project.comes("anon", "2.0.0", private(false)).await;
    client.says("1", "realtime:slow", "phx_join", join).await;
    sleep(Duration::from_secs(4)).await;
    assert!(why(&answer(&mut client).await).starts_with("QueryCanceled: "));
}

#[tokio::test]
async fn the_policies_say_who_sends() {
    let Some(project) = Project::start("sends", POLICIES).await else { return };
    let mut alice = project.is_in(ALICE, "stage").await;
    let mut bob = project.is_in(BOB, "stage").await;
    let mut visitor = project.is_in("anon", "stage").await;
    let mut server = project.is_in("server", "stage").await;
    let (mut public, _) = project.joins("anon", "stage", json!({})).await;

    alice.says("2", "realtime:stage", "broadcast", says("moved", json!({ "x": 1 }))).await;
    assert_eq!(answer(&mut alice).await, answered("ok", json!({})));
    for client in [&mut bob, &mut visitor, &mut server] {
        assert_eq!(app(client.hears().await), ("moved".into(), json!({ "x": 1 }), Value::Null));
    }
    // Nobody hears what Bob has to say, and he hears why.
    for reference in ["2", "3"] {
        bob.says(reference, "realtime:stage", "broadcast", says("moved", json!({ "x": 2 }))).await;
        assert_eq!(answer(&mut bob).await, answered("error", json!({ "error": "unauthorized" })));
    }
    server.says("2", "realtime:stage", "broadcast", says("moved", json!({ "x": 3 }))).await;
    assert_eq!(answer(&mut server).await, answered("ok", json!({})));
    for client in [&mut alice, &mut bob, &mut visitor] {
        assert_eq!(app(client.hears().await).1, json!({ "x": 3 }));
    }
    // What is sent in the public channel stays there, too.
    public.says("2", "realtime:stage", "broadcast", says("moved", json!({ "x": 4 }))).await;
    for client in [&mut alice, &mut bob, &mut visitor, &mut server, &mut public] {
        client.hears_nothing().await;
    }

    // Without `ack` a refused message is passed over in silence.
    let (mut quiet, _) = project.joins(BOB, "stage", json!({ "private": true })).await;
    quiet.says("2", "realtime:stage", "broadcast", says("moved", json!({}))).await;
    quiet.hears_nothing().await;
    // Whoever only sees who is there hears nothing of what is sent.
    let (mut sees, _) = project.joins(ALICE, "lobby", private(true)).await;
    assert_eq!(sees.text().await[3], "presence_state");
    let mut server = project.is_in("server", "lobby").await;
    server.says("2", "realtime:lobby", "broadcast", says("moved", json!({}))).await;
    assert_eq!(answer(&mut server).await, answered("ok", json!({})));
    sees.hears_nothing().await;
}

#[tokio::test]
async fn the_policies_say_who_is_seen_and_who_sees() {
    let Some(project) = Project::start("sees", POLICIES).await else { return };
    let track = || json!({ "type": "presence", "event": "track", "payload": { "name": "Ada" } });
    let mut watches = Vec::new();
    for who in [BOB, "server"] {
        let (mut client, answer) = project.joins(who, "stage", private(true)).await;
        assert_eq!((answer, client.text().await[3].clone()), (joined(), json!("presence_state")));
        watches.push(client);
    }
    // A visitor may be there and hear what is sent, but does not see who else is.
    let (mut visitor, answer_to_visitor) = project.joins("anon", "stage", private(true)).await;
    assert_eq!(answer_to_visitor, joined());

    // Alice has not asked for it before. Who says that they are there wants to know who else is.
    let mut alice = project.is_in(ALICE, "stage").await;
    alice.says("2", "realtime:stage", "presence", track()).await;
    assert_eq!(answer(&mut alice).await, answered("ok", json!({})));
    assert_eq!(alice.text().await[3], "presence_state");
    assert_eq!(alice.text().await[3], "presence_diff");
    for client in &mut watches {
        let said = client.text().await;
        assert_eq!(said[3], "presence_diff");
        let joins = said[4]["joins"].as_object().unwrap();
        assert_eq!(joins.values().next().unwrap()["metas"][0]["name"], "Ada");
    }
    visitor.hears_nothing().await;

    // Bob may see, but not be seen.
    let bob = &mut watches[0];
    for reference in ["2", "3"] {
        bob.says(reference, "realtime:stage", "presence", track()).await;
        assert_eq!(answer(bob).await, answered("error", json!({})));
    }
    bob.says("4", "realtime:stage", "presence", json!({ "event": "untrack" })).await;
    assert_eq!(answer(bob).await, answered("ok", json!({})));
    drop(alice);
    assert_eq!(bob.text().await[4]["leaves"].as_object().unwrap().len(), 1);
}

/// With another token somebody is somebody else, and the policies are asked again.
#[tokio::test]
async fn another_token() {
    let Some(project) = Project::start("tokens", POLICIES).await else { return };
    let (alice, bob) = (project.token(ALICE).unwrap(), project.token(BOB).unwrap());
    let ends = |topic: &str, message: &str| json!({ "extension": "system", "status": "error", "message": format!("{message}{topic}"), "channel": topic });

    // What only Alice may do Bob may not, and the other way round.
    let (mut client, _) = project.joins(ALICE, "stage", private(true)).await;
    assert_eq!(client.text().await[3], "presence_state");
    let speaks = || says("moved", json!({}));
    client.says("2", "realtime:stage", "broadcast", speaks()).await;
    assert_eq!(answer(&mut client).await["status"], "ok");
    for (token, status) in [(&bob, "error"), (&bob, "error"), (&alice, "ok")] {
        client.says("3", "realtime:stage", "access_token", json!({ "access_token": token })).await;
        client.says("4", "realtime:stage", "broadcast", speaks()).await;
        assert_eq!(answer(&mut client).await["status"], status);
    }
    // A visitor may still hear, but not see any more.
    client.says("5", "realtime:stage", "access_token", json!({ "access_token": "pka" })).await;
    let said = client.text().await;
    assert_eq!(said[3], "system", "{said}");
    assert_eq!(said[4], ends("stage", "You no longer have permission to read from this Channel topic: "));
    assert_eq!(client.text().await[3], "phx_close");

    // Whoever may see now what they wanted to see is told.
    let (mut client, _) = project.joins("anon", "stage", private(true)).await;
    client.hears_nothing().await;
    client.says("2", "realtime:stage", "access_token", json!({ "access_token": bob })).await;
    assert_eq!(client.text().await[3], "presence_state");

    // Nothing is left for somebody else in a channel of one's own.
    let own = format!("user:{ALICE}");
    let mut client = project.is_in(ALICE, &own).await;
    client.says("2", &format!("realtime:{own}"), "access_token", json!({ "access_token": bob })).await;
    let said = client.text().await;
    assert_eq!(said[4], ends(&own, "You do not have permissions to read from this Channel topic: "));
    assert_eq!(client.text().await[3], "phx_close");
}

#[tokio::test]
async fn the_database_sends_messages() {
    let sql = format!(
        "{POLICIES};
        CREATE TABLE notes (id int PRIMARY KEY, title text);
        CREATE FUNCTION tells() RETURNS trigger SECURITY DEFINER LANGUAGE plpgsql AS $$BEGIN
            PERFORM realtime.broadcast_changes('stage', TG_OP, TG_OP, TG_TABLE_NAME, TG_TABLE_SCHEMA, NEW, OLD);
            RETURN NULL;
        END$$;
        CREATE TRIGGER tells AFTER INSERT OR UPDATE OR DELETE ON notes FOR EACH ROW EXECUTE FUNCTION tells()"
    );
    let Some(mut project) = Project::start("messages", &sql).await else { return };
    // Nobody was there, so it is for nobody.
    project.does("SELECT realtime.send('{\"n\":0}', 'early', 'stage')").await;
    let mut two = project.is_in("anon", "stage").await;
    // It is sent as soon as they are there.
    project.does("SELECT realtime.send('{\"n\":1}', 'moved', 'stage')").await;
    let (event, payload, id) = app(two.hears().await);
    assert_eq!((event.as_str(), &payload), ("moved", &json!({ "n": 1, "id": id })), "{id}");
    assert_eq!(id.as_str().unwrap().len(), 36);

    // Version 1 of the protocol, and the public channel of that name.
    let (mut one, join) = project.comes("anon", "1.0.0", private(false)).await;
    let joins = json!({ "topic": "realtime:stage", "event": "phx_join", "payload": join, "ref": "1" });
    one.frame(TEXT, joins.to_string().as_bytes()).await;
    assert_eq!(answer(&mut one).await, joined());
    let (mut public, _) = project.joins("anon", "stage", json!({})).await;
    project
        .does(
            "SELECT realtime.send('[1]', 'list', 'stage'), realtime.send_binary('\\x00ff', 'bytes', 'stage'),
                    realtime.send('{\"id\":7}', 'open', 'stage', false), realtime.send('{}', 'other', 'elsewhere');
             INSERT INTO notes VALUES (1, 'é \"x\"'); UPDATE notes SET title = NULL; DELETE FROM notes",
        )
        .await;
    let row = |title: Value| json!({ "id": 1, "title": title });
    let changed = |operation: &str, record: Value, old: Value| json!({ "operation": operation, "table": "notes", "schema": "public", "record": record, "old_record": old });
    let changes = [
        ("INSERT", changed("INSERT", row(json!("é \"x\"")), Value::Null)),
        ("UPDATE", changed("UPDATE", row(Value::Null), row(json!("é \"x\"")))),
        ("DELETE", changed("DELETE", Value::Null, row(Value::Null))),
    ];
    for (client, bytes) in [(&mut two, true), (&mut one, false)] {
        assert_eq!(app(client.hears().await).1, json!([1]));
        if bytes {
            let (event, payload, id) = app(client.hears().await);
            assert_eq!((event.as_str(), payload, id.is_string()), ("bytes", json!([0, 255]), true));
        }
        for (event, expected) in &changes {
            let (name, mut payload, id) = app(client.hears().await);
            assert_eq!(payload.as_object_mut().unwrap().remove("id"), Some(id));
            assert_eq!((name.as_str(), &payload), (*event, expected));
        }
        client.hears_nothing().await;
    }
    assert_eq!(app(public.hears().await).1, json!({ "id": 7 }));
    public.hears_nothing().await;

    // Far more than are taken at once: all of them come, one after the other.
    project
        .does("SELECT realtime.send(jsonb_build_object('n', n, 'x', repeat('x', 300)), 'n', 'stage') FROM generate_series(1, 3000) n")
        .await;
    for n in 1..=3000 {
        assert_eq!(app(two.hears().await).1["n"], n);
    }
    drop(one);
    // What was sent is gone from there.
    let until = Instant::now() + Duration::from_secs(5);
    while project.counts("SELECT count(*) FROM realtime.messages").await > 0 {
        assert!(Instant::now() < until, "messages are left");
        sleep(Duration::from_millis(50)).await;
    }
}

/// While nobody is in a channel the database keeps nothing, and is left alone.
#[tokio::test]
async fn nobody_waits() {
    let Some(mut project) = Project::start("waits", POLICIES).await else { return };
    let mut client = project.is_in("anon", "stage").await;
    assert_eq!(project.counts("SELECT realtime.connected()::int").await, 1);
    client.says("2", "realtime:stage", "phx_leave", json!({})).await;
    answer(&mut client).await;
    drop(client);
    // Whoever is back within a moment misses nothing, and may even hear what was sent just before.
    project.does("SELECT realtime.send('{\"n\":1}', 'moved', 'stage')").await;
    let (mut client, _) = project.joins("anon", "stage", private(false)).await;
    project.does("SELECT realtime.send('{\"n\":2}', 'moved', 'stage')").await;
    let mut heard = app(client.hears().await).1;
    if heard["n"] == 1 {
        heard = app(client.hears().await).1;
    }
    assert_eq!(heard["n"], 2);
    drop(client);
    let until = Instant::now() + Duration::from_secs(10);
    while project.counts("SELECT realtime.connected()::int").await > 0 {
        assert!(Instant::now() < until, "the database still keeps messages");
        sleep(Duration::from_millis(100)).await;
    }
    project.does("SELECT realtime.send('{\"n\":3}', 'moved', 'stage')").await;
    assert_eq!(project.counts("SELECT count(*) FROM realtime.messages").await, 0);
    let mut client = project.is_in("anon", "stage").await;
    project.does("SELECT realtime.send('{\"n\":4}', 'moved', 'stage')").await;
    assert_eq!(app(client.hears().await).1["n"], 4);
    drop(client);
    project.server.is_empty().await;
}

#[tokio::test]
async fn messages_over_http() {
    let Some(project) = Project::start("http", POLICIES).await else { return };
    let mut hears = project.is_in("anon", "stage").await;
    let (mut public, _) = project.joins("anon", "stage", json!({})).await;
    let headers = |who: &str| match project.token(who) {
        Some(token) => format!("apikey: pka\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\n"),
        None if who == "server" => format!("apikey: {SECRET}\r\ncontent-type: application/json\r\n"),
        None => "apikey: pka\r\ncontent-type: application/json\r\n".to_owned(),
    };
    let one = |topic: &str, n: u32, private: bool| json!({ "topic": topic, "event": "moved", "payload": { "n": n }, "private": private });
    // Whether a message of a batch may go to a private channel is not said.
    for (who, n) in [("anon", 1), (BOB, 2), (ALICE, 3), ("server", 4)] {
        let batch = json!({ "messages": [one("stage", n, true), one("stage", 10 * n, false), one("stage", n, true)] });
        let (status, _, body) =
            project.server.sends("/api/broadcast", &headers(who), batch.to_string().as_bytes()).await;
        assert_eq!((status, body.len()), (202, 0), "{who}");
        assert_eq!(app(public.hears().await).1["n"], 10 * n);
        if n > 2 {
            assert_eq!(app(hears.hears().await).1["n"], n);
            assert_eq!(app(hears.hears().await).1["n"], n);
        }
    }
    // For one message it is, whoever is there.
    for (who, topic, status, message) in [
        (ALICE, "stage", 202, ""),
        ("server", "stage", 202, ""),
        (ALICE, "nowhere", 403, "Unauthorized"),
        (BOB, "stage", 403, "Unauthorized"),
        ("anon", "stage", 403, "Unauthorized"),
        (BOB, "broken", 422, "RLS policy error"),
    ] {
        let path = format!("/api/broadcast/{topic}/events/moved?private=true");
        let (got, _, body) = project.server.sends(&path, &headers(who), br#"{"n":5}"#).await;
        assert_eq!(got, status, "{who} to {topic}");
        if status == 202 {
            assert_eq!(app(hears.hears().await), ("moved".into(), json!({ "n": 5 }), Value::Null));
        } else {
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({ "message": message }), "{who}");
        }
    }
    hears.hears_nothing().await;
    public.hears_nothing().await;
}

/// A project may do without public channels.
#[tokio::test]
async fn only_private_channels() {
    let Some(project) = Project::start("only", POLICIES).await else { return };
    let mut private_one = project.is_in("anon", "stage").await;
    let (mut public, answer) = project.joins("anon", "stage", json!({})).await;
    assert_eq!(answer, joined());
    let mut routes = snapshot("public", &["a", "b"], &project.server.signer, &json!({}));
    routes.databases[0].settings.realtime_private_only = true;
    project.server.service.set_routes(Routes::new(routes));

    let only = "This project only allows private channels";
    let said = public.text().await;
    let told = json!({ "extension": "system", "status": "error", "message": only, "channel": "stage" });
    assert_eq!((&said[3], &said[4]), (&json!("system"), &told));
    assert_eq!(public.text().await[3], "phx_close");
    let (_client, answer) = project.joins("anon", "stage", json!({})).await;
    assert_eq!(why(&answer), format!("PrivateOnly: {only}"));
    let headers = format!("apikey: {SECRET}\r\ncontent-type: application/json\r\n");
    let entry = |private: bool| json!({ "topic": "stage", "event": "moved", "payload": {}, "private": private });
    let batch = |entries: Value| json!({ "messages": entries }).to_string();
    for (path, body, status) in [
        ("/api/broadcast", batch(json!([entry(true), entry(false)])), 403),
        ("/api/broadcast/stage/events/moved", "{}".to_owned(), 403),
        ("/api/broadcast", batch(json!([entry(true)])), 202),
        ("/api/broadcast/stage/events/moved?private=true", "{}".to_owned(), 202),
    ] {
        let (got, _, body) = project.server.sends(path, &headers, body.as_bytes()).await;
        assert_eq!(got, status, "{path}");
        if status == 403 {
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({ "message": only }));
        } else {
            app(private_one.hears().await);
        }
    }
    private_one.hears_nothing().await;
}

/// The project has a schema `realtime` of its own, or its database is away.
#[tokio::test]
async fn a_database_that_does_not_answer() {
    let Some(mut project) = Project::start("without", "DROP SCHEMA realtime CASCADE").await else { return };
    project.does("DROP FUNCTION _platform.messages_clear(), _platform.messages_take(integer, integer)").await;
    let (mut public, answer) = project.joins("anon", "room", json!({ "broadcast": { "self": true } })).await;
    assert_eq!(answer, joined());
    public.says("2", "realtime:room", "broadcast", says("moved", json!({}))).await;
    assert_eq!(app(public.hears().await).0, "moved");
    let (_client, answer) = project.joins(ALICE, "room", private(false)).await;
    assert_eq!(why(&answer), refused("room"));

    let server = common::sockets::Server::start(common::sockets::LIMITS).await;
    let mut client = server.socket("2.0.0").await;
    let answer = client.joins("room", json!({ "config": private(false) })).await;
    assert_eq!(why(&answer), "UnableToConnectToProject: Realtime was unable to connect to the project database");
    assert_eq!(client.joins("room", json!({})).await, joined());
}
