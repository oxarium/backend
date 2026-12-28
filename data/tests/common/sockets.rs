//! `/realtime/v1` through the real listener, and a client of it that speaks as `realtime-js` does.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use oxa_data::realtime::Limits;
use oxa_data::revocations::Revocations;
use oxa_data::server::Service;
use oxa_data::snapshot::Routes;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use super::{Signer, Straight, snapshot, straight};

pub const LIMITS: Limits = Limits { bytes: 8 << 20, sockets: 100 };
pub const SOON: Duration = Duration::from_secs(5);

pub const TEXT: u8 = 1;
pub const BINARY: u8 = 2;
pub const PING: u8 = 9;

pub struct Server {
    pub addr: SocketAddr,
    pub service: Arc<Service<Straight>>,
    pub revocations: Arc<RwLock<Revocations>>,
    pub signer: Signer,
    pub stop: oneshot::Sender<()>,
    pub ended: JoinHandle<()>,
    /// What is free in the budget as long as nobody is there.
    pub free: usize,
}

impl Server {
    /// Projects `a` and `b`, and no database.
    pub async fn start(limits: Limits) -> Self {
        Self::of(straight("127.0.0.1:1"), limits).await
    }

    /// The same with a database for both, whose schema `public` is exposed.
    pub async fn of(connect: Straight, limits: Limits) -> Self {
        let signer = Signer::new();
        let revocations = Arc::new(RwLock::new(Revocations::new()));
        let service = Arc::new(Service::new(connect, revocations.clone()).with_realtime(limits));
        service.set_routes(Routes::new(snapshot("public", &["a", "b"], &signer, &json!({}))));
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
    pub fn ends(&self, seq: i64, entries: &Value) {
        let answer = serde_json::from_value(json!({ "seq": seq, "entries": entries })).unwrap();
        self.revocations.write().unwrap().apply(answer, now());
    }

    /// A socket that is asked for with `query` and these headers, or why there is none.
    pub async fn asks(&self, query: &str, headers: &str) -> Result<Client, (u16, Value)> {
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
    pub async fn socket(&self, vsn: &str) -> Client {
        let asked = self.asks(&format!("?apikey=pka&vsn={vsn}"), "sec-websocket-version: 13\r\n").await;
        asked.unwrap_or_else(|(status, why)| panic!("{status} {why}"))
    }

    /// An HTTP request to project `a`: the status, the head and the body of its answer.
    pub async fn sends(&self, path: &str, headers: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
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
    pub async fn is_empty(&self) {
        let until = Instant::now() + SOON;
        let realtime = self.service.realtime();
        while (realtime.open(), realtime.bytes_free()) != (0, self.free) {
            assert!(Instant::now() < until, "{} open, {} of {}", realtime.open(), realtime.bytes_free(), self.free);
            sleep(Duration::from_millis(5)).await;
        }
    }
}

pub fn now() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap()
}

pub async fn head_of(io: &mut BufReader<TcpStream>) -> (u16, String) {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(timeout(SOON, io.read_line(&mut head)).await.unwrap().unwrap(), 0, "{head}");
    }
    (head[9..12].parse().unwrap(), head)
}

pub async fn body_of(io: &mut BufReader<TcpStream>, head: &str) -> Vec<u8> {
    let len = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap_or("0");
    let mut body = vec![0; len.parse().unwrap()];
    timeout(SOON, io.read_exact(&mut body)).await.unwrap().unwrap();
    body
}

#[derive(Debug, PartialEq)]
pub enum Heard {
    /// `[join_ref, ref, topic, event, payload]`, also from those who speak version 1.
    Text(Value),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>),
    /// The connection ends without a word.
    Gone,
}

pub struct Client {
    pub io: BufReader<TcpStream>,
}

impl Client {
    pub async fn frame(&mut self, opcode: u8, payload: &[u8]) {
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
    pub async fn says(&mut self, reference: &str, topic: &str, event: &str, payload: Value) {
        self.frame(TEXT, json!(["1", reference, topic, event, payload]).to_string().as_bytes()).await;
    }

    pub async fn reads(&mut self) -> std::io::Result<Heard> {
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

    pub async fn hears(&mut self) -> Heard {
        timeout(SOON, self.reads()).await.expect("something is said").unwrap_or(Heard::Gone)
    }

    pub async fn text(&mut self) -> Value {
        match self.hears().await {
            Heard::Text(text) => text,
            other => panic!("{other:?}"),
        }
    }

    /// Nothing was said to it before this.
    pub async fn hears_nothing(&mut self) {
        self.frame(PING, b"?").await;
        assert_eq!(self.hears().await, Heard::Pong(b"?".to_vec()));
    }

    /// Joins `realtime:<name>` in version 2, and gives the answer.
    pub async fn joins(&mut self, name: &str, payload: Value) -> Value {
        self.says("1", &format!("realtime:{name}"), "phx_join", payload).await;
        let mut answer = self.text().await;
        assert_eq!(answer[3], "phx_reply", "{answer}");
        answer[4].take()
    }

    pub async fn is_closed(&mut self, code: u16) {
        assert_eq!(self.hears().await, Heard::Close(Some(code)));
        assert_eq!(self.hears().await, Heard::Gone);
    }
}

pub fn joined() -> Value {
    json!({ "status": "ok", "response": { "postgres_changes": [] } })
}

/// Why a channel is not joined.
pub fn why(answer: &Value) -> &str {
    assert_eq!(answer["status"], "error", "{answer}");
    answer["response"]["reason"].as_str().unwrap()
}
