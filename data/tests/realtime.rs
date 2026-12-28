//! `/realtime/v1` through the real listener: what a client of `realtime-js` says, and what it is told.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use common::{SECRET, Signer, Straight};
use oxa_data::realtime::Limits;
use oxa_data::revocations::{Revocations, rfc3339};
use oxa_data::server::Service;
use oxa_data::snapshot::Routes;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const LIMITS: Limits = Limits { bytes: 8 << 20, sockets: 100 };
const SOON: Duration = Duration::from_secs(5);

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const PING: u8 = 9;

struct Server {
    addr: SocketAddr,
    service: Arc<Service<Straight>>,
    revocations: Arc<RwLock<Revocations>>,
    signer: Signer,
    stop: oneshot::Sender<()>,
    ended: JoinHandle<()>,
    /// What is free in the budget as long as nobody is there.
    free: usize,
}

impl Server {
    /// Projects `a` and `b`.
    async fn start(limits: Limits) -> Self {
        let signer = Signer::new();
        let revocations = Arc::new(RwLock::new(Revocations::new()));
        let service = Service::new(common::straight("127.0.0.1:1"), revocations.clone()).with_realtime(limits);
        let service = Arc::new(service);
        service.set_routes(Routes::new(common::snapshot("none", &["a", "b"], &signer, &json!({}))));
        let listener = oxa_data::listen("127.0.0.1:0".parse().unwrap(), oxa_data::Receive::Little).unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let until = async {
            let _ = stopped.await;
        };
        let ended = tokio::spawn(oxa_data::listener::serve(listener, service.clone(), until));
        let free = service.realtime().bytes_free();
        let server = Self { addr, service, revocations, signer, stop, ended, free };
        server.ends(0, &json!([]));
        server
    }

    /// Sessions end.
    fn ends(&self, seq: i64, entries: &Value) {
        let answer = serde_json::from_value(json!({ "seq": seq, "entries": entries })).unwrap();
        self.revocations.write().unwrap().apply(answer, now());
    }

    /// A socket that is asked for with `query` and these headers, or why there is none.
    async fn asks(&self, query: &str, headers: &str) -> Result<Client, (u16, Value)> {
        let mut io = BufReader::new(TcpStream::connect(self.addr).await.unwrap());
        let head = format!(
            "GET /realtime/v1/websocket{query} HTTP/1.1\r\nhost: a.apps.test\r\nconnection: Upgrade\r\n\
             upgrade: websocket\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n{headers}\r\n"
        );
        io.write_all(head.as_bytes()).await.unwrap();
        let (status, head) = head_of(&mut io).await;
        if status != 101 {
            return Err((status, serde_json::from_slice(&body_of(&mut io, &head).await).unwrap()));
        }
        assert!(head.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "{head}");
        Ok(Client { io })
    }

    /// A socket of project `a`.
    async fn socket(&self, vsn: &str) -> Client {
        let asked = self.asks(&format!("?apikey=pka&vsn={vsn}"), "sec-websocket-version: 13\r\n").await;
        asked.unwrap_or_else(|(status, why)| panic!("{status} {why}"))
    }

    /// An HTTP request to project `a`: the status, the head and the body of its answer.
    async fn sends(&self, path: &str, headers: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
        let mut io = BufReader::new(TcpStream::connect(self.addr).await.unwrap());
        let head = format!(
            "POST /realtime/v1{path} HTTP/1.1\r\nhost: a.apps.test\r\ncontent-length: {}\r\n{headers}\r\n",
            body.len()
        );
        io.write_all(&[head.as_bytes(), body].concat()).await.unwrap();
        let (status, head) = head_of(&mut io).await;
        let body = body_of(&mut io, &head).await;
        (status, head, body)
    }

    /// All sockets are gone, and what they held is given back.
    async fn is_empty(&self) {
        let until = Instant::now() + SOON;
        let realtime = self.service.realtime();
        while (realtime.open(), realtime.bytes_free()) != (0, self.free) {
            assert!(Instant::now() < until, "{} open, {} of {}", realtime.open(), realtime.bytes_free(), self.free);
            sleep(Duration::from_millis(5)).await;
        }
    }
}

fn now() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap()
}

async fn head_of(io: &mut BufReader<TcpStream>) -> (u16, String) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(timeout(SOON, io.read_line(&mut head)).await.unwrap().unwrap(), 0, "{head}");
    }
    (head[9..12].parse().unwrap(), head)
}

async fn body_of(io: &mut BufReader<TcpStream>, head: &str) -> Vec<u8> {
    let len = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap_or("0");
    let mut body = vec![0; len.parse().unwrap()];
    timeout(SOON, io.read_exact(&mut body)).await.unwrap().unwrap();
    body
}

#[derive(Debug, PartialEq)]
enum Heard {
    /// `[join_ref, ref, topic, event, payload]`, also from those who speak version 1.
    Text(Value),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>),
    /// The connection ends without a word.
    Gone,
}

struct Client {
    io: BufReader<TcpStream>,
}

impl Client {
    async fn frame(&mut self, opcode: u8, payload: &[u8]) {
        let mask = [7, 0, 255, 90];
        let mut frame = vec![0x80 | opcode];
        match payload.len() {
            len @ 0..=125 => frame.push(0x80 | len as u8),
            len @ 126..=0xffff => {
                frame.push(0x80 | 126);
                frame.extend((len as u16).to_be_bytes());
            }
            len => {
                frame.push(0x80 | 127);
                frame.extend((len as u64).to_be_bytes());
            }
        }
        frame.extend(mask);
        frame.extend(payload.iter().enumerate().map(|(i, byte)| byte ^ mask[i % 4]));
        self.io.write_all(&frame).await.unwrap();
    }

    /// Says something in version 2.
    async fn says(&mut self, reference: &str, topic: &str, event: &str, payload: Value) {
        self.frame(TEXT, json!(["1", reference, topic, event, payload]).to_string().as_bytes()).await;
    }

    async fn reads(&mut self) -> std::io::Result<Heard> {
        let opcode = self.io.read_u8().await?;
        assert_eq!(opcode & 0xf0, 0x80, "whole, and without extensions");
        let len = match self.io.read_u8().await? {
            126 => usize::from(self.io.read_u16().await?),
            127 => usize::try_from(self.io.read_u64().await?).unwrap(),
            len => usize::from(len),
        };
        let mut payload = vec![0; len];
        self.io.read_exact(&mut payload).await?;
        Ok(match opcode & 0x0f {
            TEXT => Heard::Text(match serde_json::from_slice(&payload).unwrap() {
                Value::Object(one) => json!([null, one["ref"], one["topic"], one["event"], one["payload"]]),
                two => two,
            }),
            BINARY => Heard::Binary(payload),
            8 => Heard::Close(payload.first_chunk().map(|code| u16::from_be_bytes(*code))),
            10 => Heard::Pong(payload),
            other => panic!("{other}"),
        })
    }

    async fn hears(&mut self) -> Heard {
        timeout(SOON, self.reads()).await.expect("something is said").unwrap_or(Heard::Gone)
    }

    async fn text(&mut self) -> Value {
        match self.hears().await {
            Heard::Text(text) => text,
            other => panic!("{other:?}"),
        }
    }

    /// Nothing was said to it before this.
    async fn hears_nothing(&mut self) {
        self.frame(PING, b"?").await;
        assert_eq!(self.hears().await, Heard::Pong(b"?".to_vec()));
    }

    /// Joins `realtime:<name>` in version 2, and gives the answer.
    async fn joins(&mut self, name: &str, payload: Value) -> Value {
        self.says("1", &format!("realtime:{name}"), "phx_join", payload).await;
        let mut answer = self.text().await;
        assert_eq!(answer[3], "phx_reply", "{answer}");
        answer[4].take()
    }

    async fn is_closed(&mut self, code: u16) {
        assert_eq!(self.hears().await, Heard::Close(Some(code)));
        assert_eq!(self.hears().await, Heard::Gone);
    }
}

fn joined() -> Value {
    json!({ "status": "ok", "response": { "postgres_changes": [] } })
}

/// Why a channel is not joined.
fn why(answer: &Value) -> &str {
    assert_eq!(answer["status"], "error", "{answer}");
    answer["response"]["reason"].as_str().unwrap()
}

#[tokio::test]
async fn who_may_open_a_socket() {
    let server = Server::start(LIMITS).await;
    let good = "sec-websocket-version: 13\r\n";
    for (query, headers, status, error) in [
        ("?vsn=2.0.0", good, 401, "API key is missing"),
        ("?apikey=pkb&vsn=2.0.0", good, 401, "Invalid API key or token"),
        ("?apikey=pka&vsn=3.0.0", good, 403, "This version of the protocol is not known here"),
        ("?apikey=pka", "sec-websocket-version: 8\r\n", 426, "WebSockets are spoken here in version 13"),
    ] {
        let refused = server.asks(query, headers).await.err();
        assert_eq!(refused, Some((status, json!({ "error": error }))), "{query}");
    }
    // A secret key opens one from a server, never from a page; and a key may come in a header.
    let secret = format!("?apikey={SECRET}");
    assert!(server.asks(&secret, good).await.is_ok());
    let page = format!("{good}origin: https://example.com\r\n");
    assert_eq!(server.asks(&secret, &page).await.err().map(|(status, _)| status), Some(401));
    assert!(server.asks("", &format!("{good}apikey: pka\r\n")).await.is_ok());
    let (status, _, body) = server.sends("/websocket", "apikey: pka\r\n", b"").await;
    assert_eq!((status, body.is_empty()), (404, false), "nobody posts there");
    server.is_empty().await;
}

#[tokio::test]
async fn everybody_in_a_channel_hears_what_is_sent() {
    let server = Server::start(LIMITS).await;
    let (mut two, mut one, mut other) =
        (server.socket("2.0.0").await, server.socket("1.0.0").await, server.socket("2.0.0").await);
    two.says("7", "phoenix", "heartbeat", json!({})).await;
    assert_eq!(two.text().await, json!([null, "7", "phoenix", "phx_reply", { "status": "ok", "response": {} }]));
    let config = json!({ "config": { "broadcast": { "ack": true, "self": false } } });
    assert_eq!(two.joins("room", config).await, joined());
    assert_eq!(other.joins("room 2", json!({})).await, joined());
    let join = json!({ "topic": "realtime:room", "event": "phx_join", "ref": "1", "join_ref": "1",
                       "payload": { "config": { "broadcast": { "self": "true" } } } });
    one.frame(TEXT, join.to_string().as_bytes()).await;
    assert_eq!(one.text().await, json!([null, "1", "realtime:room", "phx_reply", joined()]));

    // From version 2, as a text: it is passed on as it is, and acknowledged.
    let moved = json!({ "type": "broadcast", "event": "moved", "payload": { "x": 1.50, "y": "é" }, "more": 1 });
    two.says("2", "realtime:room", "broadcast", moved.clone()).await;
    let done = json!(["1", "2", "realtime:room", "phx_reply", { "status": "ok", "response": {} }]);
    assert_eq!(two.text().await, done);
    assert_eq!(one.text().await, json!([null, null, "realtime:room", "broadcast", moved]));
    // From version 1, which wants to have its own ones too.
    let said = json!({ "topic": "realtime:room", "event": "broadcast", "ref": "3", "payload": moved });
    one.frame(TEXT, said.to_string().as_bytes()).await;
    for client in [&mut one, &mut two] {
        assert_eq!(client.text().await, json!([null, null, "realtime:room", "broadcast", moved]));
    }

    // In the binary form, JSON reaches both and bytes only those who can have them.
    let binary =
        |json: u8, payload: &[u8]| [&[3, 1, 1, 13, 5, 2, json][..], b"19realtime:roommoved{}", payload].concat();
    two.frame(BINARY, &binary(1, b"[1,2]")).await;
    assert_eq!(two.text().await[1], "9");
    let wrapped = json!({ "type": "broadcast", "event": "moved", "payload": [1, 2] });
    assert_eq!(one.text().await, json!([null, null, "realtime:room", "broadcast", wrapped]));
    let mut third = server.socket("2.0.0").await;
    assert_eq!(third.joins("room", json!({})).await, joined());
    two.frame(BINARY, &binary(0, &[0, 159, 146])).await;
    assert_eq!(two.text().await[1], "9");
    let expected = [&[4, 13, 5, 0, 0][..], b"realtime:roommoved", &[0, 159, 146]].concat();
    assert_eq!(third.hears().await, Heard::Binary(expected));
    for client in [&mut one, &mut other, &mut two, &mut third] {
        client.hears_nothing().await;
    }
    drop((one, two, third, other));
    server.is_empty().await;
}

#[tokio::test]
async fn everybody_knows_who_is_there() {
    let server = Server::start(LIMITS).await;
    let (mut a, mut b) = (server.socket("2.0.0").await, server.socket("2.0.0").await);
    let config = |key: &str| json!({ "config": { "presence": { "enabled": true, "key": key } } });
    let state = |client: Value| {
        assert_eq!((&client[0], &client[3]), (&json!("1"), &json!("presence_state")), "{client}");
        client[4].clone()
    };
    assert_eq!(a.joins("room", config("ayu")).await, joined());
    assert_eq!(state(a.text().await), json!({}));
    a.says("2", "realtime:room", "presence", json!({ "type": "presence", "event": "track", "payload": { "at": 1 } }))
        .await;
    assert_eq!(a.text().await[4], json!({ "status": "ok", "response": {} }));
    let came = a.text().await;
    let first = came[4]["joins"]["ayu"]["metas"][0]["phx_ref"].as_str().unwrap().to_owned();
    let diff = json!({ "joins": { "ayu": { "metas": [{ "at": 1, "phx_ref": first }] } }, "leaves": {} });
    assert_eq!(came, json!([null, null, "realtime:room", "presence_diff", diff]));

    // Whoever comes later is told who is there, and hears of what changes.
    assert_eq!(b.joins("room", config("budi")).await, joined());
    assert_eq!(state(b.text().await), diff["joins"]);
    a.says("3", "realtime:room", "presence", json!({ "event": "TRACK", "payload": { "at": 2 } })).await;
    assert_eq!(a.text().await[1], "3");
    let changed = b.text().await;
    let second = changed[4]["joins"]["ayu"]["metas"][0]["phx_ref"].as_str().unwrap().to_owned();
    assert_ne!(first, second);
    let now = json!({ "at": 2, "phx_ref": second, "phx_ref_prev": first });
    let diff = json!({ "joins": { "ayu": { "metas": [now] } }, "leaves": diff["joins"] });
    assert_eq!(changed[4], diff);
    assert_eq!(a.text().await[4], diff);
    // What is no object is refused, the same again changes nothing, and what is unknown is no presence.
    for (payload, answer) in [
        (json!({ "event": "track", "payload": 7 }), json!({ "reason": "Presence track payload must be a map" })),
        (json!({ "event": "dance" }), json!({})),
    ] {
        a.says("4", "realtime:room", "presence", payload).await;
        assert_eq!(a.text().await[4], json!({ "status": "error", "response": answer }));
    }
    a.says("5", "realtime:room", "presence", json!({ "event": "track", "payload": { "at": 2 } })).await;
    assert_eq!(a.text().await[4]["status"], "ok");
    a.hears_nothing().await;

    // Whose connection ends is gone for the others.
    drop(a);
    let gone = b.text().await;
    assert_eq!(gone[4], json!({ "joins": {}, "leaves": diff["joins"] }));
    drop(b);
    server.is_empty().await;
}

#[tokio::test]
async fn channels_end() {
    let server = Server::start(LIMITS).await;
    let mut client = server.socket("2.0.0").await;
    let unmatched = json!({ "status": "error", "response": { "reason": "unmatched topic" } });
    assert_eq!(client.joins("room", json!({})).await, joined());
    client.says("2", "realtime:other", "broadcast", json!({})).await;
    assert_eq!(client.text().await, json!([null, "2", "realtime:other", "phx_reply", unmatched]));
    client.says("3", "other", "phx_join", json!({})).await;
    assert_eq!(client.text().await, json!([null, "3", "other", "phx_reply", unmatched]));
    // Joined again: the new one is answered, and the old one ends.
    client.frame(TEXT, json!(["9", "9", "realtime:room", "phx_join", {}]).to_string().as_bytes()).await;
    assert_eq!(client.text().await, json!(["9", "9", "realtime:room", "phx_reply", joined()]));
    assert_eq!(client.text().await, json!(["1", "1", "realtime:room", "phx_close", {}]));
    // What means the old one says nothing to the new one.
    client.says("10", "realtime:room", "phx_leave", json!({})).await;
    client.says("10", "realtime:room", "presence", json!({ "event": "untrack" })).await;
    client.hears_nothing().await;
    let untracked = json!({ "status": "ok", "response": {} });
    client.frame(TEXT, json!([null, "10", "realtime:room", "presence", {}]).to_string().as_bytes()).await;
    assert_eq!(client.text().await, json!(["9", "10", "realtime:room", "phx_reply", untracked]));
    client.frame(TEXT, json!(["9", "11", "realtime:room", "phx_leave", {}]).to_string().as_bytes()).await;
    let left = json!({ "status": "ok", "response": {} });
    assert_eq!(client.text().await, json!(["9", "11", "realtime:room", "phx_reply", left]));
    assert_eq!(client.text().await, json!(["9", "9", "realtime:room", "phx_close", {}]));
    client.says("12", "realtime:room", "phx_leave", json!({})).await;
    assert_eq!(client.text().await, json!(["1", "12", "realtime:room", "phx_reply", left]));
    for (name, payload, reason) in [
        ("", json!({}), "TopicNameRequired: You must provide a topic name"),
        (
            "secrets",
            json!({ "config": { "private": true } }),
            "Unauthorized: You do not have permissions to read from this Channel topic: secrets",
        ),
        (
            "k",
            json!({ "config": { "presence": { "key": "k".repeat(1025) } } }),
            "PresenceKeyTooLarge: Presence key is 1025 bytes, the maximum is 1024 bytes",
        ),
    ] {
        assert_eq!(why(&client.joins(name, payload).await), reason);
    }
    // What nobody can read is passed over.
    for wrong in ["", "{}", "[1]", r#"["1","1","realtime:room"]"#, "hello"] {
        client.frame(TEXT, wrong.as_bytes()).await;
    }
    client.hears_nothing().await;
    client.frame(8, &3000u16.to_be_bytes()).await;
    client.is_closed(3000).await;
    let mut client = server.socket("2.0.0").await;
    client.frame(8, b"").await;
    assert_eq!((client.hears().await, client.hears().await), (Heard::Close(None), Heard::Gone));
    server.is_empty().await;
}

#[tokio::test]
async fn a_token_counts_as_long_as_its_session() {
    let server = Server::start(LIMITS).await;
    let mut client = server.socket("2.0.0").await;
    let good = server.signer.token("a", "{}");
    let with = |token: &str| json!({ "access_token": token });
    assert_eq!(client.joins("mine", with(&good)).await, joined());
    assert_eq!(client.joins("all", with("pka")).await, joined());
    for (token, code) in [
        ("nonsense".to_owned(), "MalformedJWT: The token provided is not a valid JWT"),
        (Signer::new().token("a", "{}"), "JwtSignatureError: Failed to validate JWT signature"),
        (server.signer.token("b", "{}"), "InvalidJWTToken: The token is not for this project"),
    ] {
        assert_eq!(why(&client.joins("other", with(&token)).await), code);
    }
    // The session ends: its channel does too, and the others stay.
    server.ends(1, &json!([{ "project_id": "pa", "session_ids": ["s1"], "before": rfc3339(now() + 1) }]));
    server.service.realtime().revoked(&["pa".to_owned()].into());
    let ended = json!({ "extension": "system", "status": "error", "channel": "mine",
                        "message": "The session of this token has ended" });
    assert_eq!(client.text().await, json!(["1", null, "realtime:mine", "system", ended]));
    assert_eq!(client.text().await, json!(["1", "1", "realtime:mine", "phx_close", {}]));
    assert_eq!(why(&client.joins("mine", with(&good)).await), "Unauthorized: The session of this token has ended");
    // A client that sends such a token for a channel loses it.
    client.says("8", "realtime:all", "access_token", with(&good)).await;
    assert_eq!(client.text().await[4]["message"], "The session of this token has ended");
    assert_eq!(client.text().await[3], "phx_close");

    // The project has another key now: nobody stays who came with the old one.
    let mut snapshot = common::snapshot("none", &["a", "b"], &server.signer, &json!({}));
    snapshot.databases[0].publishable_key = "pknew".to_owned();
    server.service.set_routes(Routes::new(snapshot));
    client.is_closed(1008).await;
    let mut client = server.asks("?apikey=pknew", "sec-websocket-version: 13\r\n").await.unwrap();
    // Realtime is switched off there: its sockets end, and there is nothing below `/realtime/v1`.
    let mut snapshot = common::snapshot("none", &["a", "b"], &server.signer, &json!({}));
    snapshot.databases[0].settings.realtime = false;
    server.service.set_routes(Routes::new(snapshot));
    client.is_closed(1001).await;
    assert_eq!(server.asks("?apikey=pka", "sec-websocket-version: 13\r\n").await.err().unwrap().0, 404);
    server.service.set_routes(Routes::new(common::snapshot("none", &["a", "b"], &server.signer, &json!({}))));
    let mut client = server.socket("2.0.0").await;
    // And then the project is not there at all.
    server.service.set_routes(Routes::new(common::snapshot("none", &["b"], &server.signer, &json!({}))));
    client.is_closed(1001).await;
    server.is_empty().await;
}

#[tokio::test]
async fn messages_over_http() {
    let server = Server::start(LIMITS).await;
    let mut client = server.socket("2.0.0").await;
    assert_eq!(client.joins("room/1", json!({})).await, joined());
    let key = "apikey: pka\r\ncontent-type: application/json\r\n";
    let one = json!({ "topic": "room/1", "event": "moved", "payload": { "x": 1 } });
    let secret = json!({ "topic": "room/1", "event": "moved", "payload": { "x": 2 }, "private": true });
    let batch = json!({ "messages": [one, secret, one] }).to_string();
    let (status, head, body) = server.sends("/api/broadcast", key, batch.as_bytes()).await;
    assert_eq!((status, body.len()), (202, 0));
    assert!(head.contains("access-control-allow-origin: *\r\n"), "{head}");
    let payload = json!({ "type": "broadcast", "event": "moved", "payload": { "x": 1 } });
    for _ in 0..2 {
        assert_eq!(client.text().await, json!([null, null, "realtime:room/1", "broadcast", payload]));
    }
    // One message whose body is the payload.
    let path = "/api/broadcast/room%2F1/events/moved";
    assert_eq!(server.sends(path, key, b"[1]").await.0, 202);
    let expected =
        |json: u8, payload: &[u8]| Heard::Binary([&[4, 15, 5, 0, json][..], b"realtime:room/1moved", payload].concat());
    assert_eq!(client.hears().await, expected(1, b"[1]"));
    assert_eq!(server.sends(path, "apikey: pka\r\ncontent-type: application/octet-stream\r\n", &[0, 1]).await.0, 202);
    assert_eq!(client.hears().await, expected(0, &[0, 1]));

    let json = |body: Vec<u8>| serde_json::from_slice::<Value>(&body).unwrap();
    for (path, headers, body, status, answer) in [
        ("/api/broadcast", "", "{}", 401, json!({ "message": "Invalid API key or token" })),
        ("/api/broadcast", key, "[", 400, json!({ "message": "The body is no JSON object" })),
        ("/api/broadcast", key, "{}", 422, json!({ "errors": { "messages": ["can't be blank"] } })),
        (
            "/api/broadcast",
            key,
            r#"{"messages":[{"topic":"t","event":"e","payload":{}},{"topic":"t","event":"e"}]}"#,
            422,
            json!({ "errors": { "messages": [{}, { "payload": ["can't be blank"] }] } }),
        ),
        (
            path,
            "apikey: pka\r\ncontent-type: text/plain\r\n",
            "x",
            415,
            json!({ "error": "Unsupported Media Type. Use application/json or application/octet-stream" }),
        ),
        ("/api/broadcast/a/events/b?private=true", key, "1", 403, json!({ "message": "Unauthorized" })),
        ("/api/nothing", key, "1", 404, json!({ "message": "There is nothing at this address" })),
    ] {
        let (said, _, why) = server.sends(path, headers, body.as_bytes()).await;
        assert_eq!((said, json(why)), (status, answer), "{path} {body}");
    }
    let large = server.sends("/api/broadcast", key, " ".repeat((256 << 10) + 1).as_bytes()).await;
    assert_eq!((large.0, json(large.2)["message"].as_str().is_some()), (413, true));
    client.hears_nothing().await;
    drop(client);
    server.is_empty().await;
}

#[tokio::test]
async fn there_is_room_for_so_many() {
    let server = Server::start(Limits { bytes: 8 << 20, sockets: 4 }).await;
    // Everybody comes from one address that nobody names: half of what is there at most.
    let mut open = Vec::new();
    let refused = loop {
        match server.asks("?apikey=pka", "sec-websocket-version: 13\r\nx-forwarded-for: 203.0.113.9\r\n").await {
            Ok(client) => open.push(client),
            Err(refused) => break refused,
        }
    };
    assert_eq!((open.len(), refused), (2, (429, json!({ "error": "Too many connected users" }))));
    let another = "sec-websocket-version: 13\r\nx-forwarded-for: 203.0.113.10\r\n";
    open.push(server.asks("?apikey=pka", another).await.unwrap());
    assert!(server.asks("?apikey=pka", another).await.is_err(), "the last one is for another project");
    drop(open);
    server.is_empty().await;

    // Channels are bounded too.
    let mut client = server.socket("2.0.0").await;
    for n in 0..100 {
        assert_eq!(client.joins(&n.to_string(), json!({})).await, joined());
    }
    assert_eq!(why(&client.joins("100", json!({})).await), "ChannelRateLimitReached: Too many channels");
    drop(client);
    server.is_empty().await;
}

#[tokio::test]
async fn whoever_takes_nothing_loses_the_socket_and_the_others_do_not_wait() {
    let server = Server::start(LIMITS).await;
    let (mut from, mut slow, mut to) =
        (server.socket("2.0.0").await, server.socket("2.0.0").await, server.socket("2.0.0").await);
    let config = json!({ "config": { "broadcast": { "ack": true } } });
    for client in [&mut from, &mut slow, &mut to] {
        assert_eq!(client.joins("room", config.clone()).await, joined());
    }
    let large = json!({ "type": "broadcast", "event": "e", "payload": { "x": "x".repeat(100_000) } });
    let mut longest = Duration::ZERO;
    for n in 0..100 {
        let began = Instant::now();
        from.says("5", "realtime:room", "broadcast", large.clone()).await;
        assert_eq!(from.text().await[4]["status"], "ok", "{n}");
        assert_eq!(to.text().await[4], large, "{n}");
        longest = longest.max(began.elapsed());
    }
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    let until = Instant::now() + SOON;
    while server.service.realtime().open() > 2 {
        assert!(Instant::now() < until, "the slow one is still there");
        sleep(Duration::from_millis(5)).await;
    }
    drop((from, slow, to));
    server.is_empty().await;
}

#[tokio::test]
async fn what_is_wrong_ends_the_socket() {
    let server = Server::start(LIMITS).await;
    let mut client = server.socket("2.0.0").await;
    client.io.write_all(&[0x81, 1, b'x']).await.unwrap();
    client.is_closed(1002).await;
    let mut client = server.socket("2.0.0").await;
    client.frame(TEXT, &vec![b' '; (256 << 10) + 1]).await;
    client.is_closed(1009).await;
    // As large as it may be, and more than its connection takes at once.
    let mut client = server.socket("2.0.0").await;
    client.frame(TEXT, &vec![b' '; 256 << 10]).await;
    client.hears_nothing().await;
    drop(client);
    server.is_empty().await;
}

#[tokio::test]
async fn a_server_that_stops_says_so() {
    let server = Server::start(LIMITS).await;
    let mut clients = [server.socket("2.0.0").await, server.socket("1.0.0").await];
    assert_eq!(clients[0].joins("room", json!({})).await, joined());
    let Server { stop, ended, service, .. } = server;
    stop.send(()).unwrap();
    for client in &mut clients {
        client.is_closed(1012).await;
    }
    drop(clients);
    timeout(Duration::from_secs(2), ended).await.expect("it does not wait longer than it has to").unwrap();
    assert_eq!(service.realtime().open(), 0);
}
