//! Both ends of what goes through the console piece by piece (contract exec.md): a person's WebSocket, and a server's
//! stream at the agents' listener, over real connections.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::common::agent::SimAgent;
use crate::common::{Auth, ORIGIN_OK, TestApp};

pub const PROTOCOL: &str = "oxarium-exec.v1";
/// Whatever is to come is there by then.
pub const SOON: Duration = Duration::from_secs(20);

pub async fn soon<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(SOON, what).await.expect("this never comes")
}

// ------------------------------------------------------------------ a person

pub struct Person {
    pub ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    pub request_id: String,
}

/// What a client gets.
#[derive(Debug, PartialEq)]
pub enum Said {
    Word(Value),
    Bytes(u8, Vec<u8>),
    Closed(u16),
}

/// The console at an address of its own: an upgrade needs a connection.
pub async fn listen(app: &TestApp) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), std::future::pending()));
    addr
}

pub fn asks(at: SocketAddr, path: &str, who: &Auth, origin: Option<&str>, protocol: Option<&str>) -> http::Request<()> {
    let mut request = format!("ws://{at}{path}").into_client_request().unwrap();
    let headers = request.headers_mut();
    match who {
        Auth::None => {}
        Auth::Cookie(value) => drop(headers.insert("cookie", format!("sid={value}").parse().unwrap())),
        Auth::Bearer(token) => drop(headers.insert("authorization", format!("Bearer {token}").parse().unwrap())),
    }
    for (name, value) in [("origin", origin), ("sec-websocket-protocol", protocol)] {
        if let Some(value) = value {
            headers.insert(name, value.parse().unwrap());
        }
    }
    request
}

impl Person {
    /// The upgrade, and nothing else yet.
    pub async fn comes(at: SocketAddr, path: &str, who: &Auth) -> Self {
        let origin = matches!(who, Auth::Cookie(_)).then_some(ORIGIN_OK);
        let (ws, answer) = connect_async(asks(at, path, who, origin, Some(PROTOCOL))).await.unwrap();
        assert_eq!(answer.headers()["sec-websocket-protocol"], PROTOCOL);
        Self { ws, request_id: answer.headers()["x-request-id"].to_str().unwrap().to_owned() }
    }

    pub async fn opens(at: SocketAddr, path: &str, who: &Auth, start: Value) -> Self {
        let mut person = Self::comes(at, path, who).await;
        person.says(json!({ "start": start })).await;
        person
    }

    pub async fn says(&mut self, word: Value) {
        self.ws.send(Message::Text(word.to_string().into())).await.unwrap();
    }

    pub async fn types(&mut self, channel: u8, bytes: &[u8]) {
        self.ws.send(Message::Binary([&[channel], bytes].concat().into())).await.unwrap();
    }

    /// The next message, but for those that only keep the connection open.
    pub async fn hears(&mut self) -> Said {
        loop {
            match soon(self.ws.next()).await.expect("a close comes first").unwrap() {
                Message::Text(text) => return Said::Word(serde_json::from_str(&text).unwrap()),
                Message::Binary(bytes) => return Said::Bytes(bytes[0], bytes[1..].to_vec()),
                Message::Close(frame) => return Said::Closed(frame.unwrap().code.into()),
                _ => {}
            }
        }
    }

    /// The last word of a terminal, and the code of its close.
    pub async fn ends(mut self) -> (Value, u16) {
        let Said::Word(word) = self.hears().await else { panic!("no word") };
        let Said::Closed(code) = self.hears().await else { panic!("not the last word: {word}") };
        assert!(soon(self.ws.next()).await.is_none());
        (word, code)
    }

    /// The code of the refusal, and all of it.
    pub async fn refused(self) -> (String, Value) {
        let request_id = self.request_id.clone();
        let (word, code) = self.ends().await;
        let refused = word["refused"].clone();
        assert_eq!((code, &refused["request_id"]), (1008, &json!(request_id)), "{word}");
        (refused["code"].as_str().unwrap().to_owned(), refused)
    }
}

pub fn ended(exit_code: Option<i32>, problem: Option<&str>) -> (Value, u16) {
    (json!({ "ended": { "exit_code": exit_code, "problem": problem } }), 1000)
}

// ------------------------------------------------------------------ a server

pub struct Server {
    pub stream: TlsStream<TcpStream>,
}

impl Server {
    pub async fn joins(node: &SimAgent, given: &Value) -> Self {
        let stream = node.stream(given["id"].as_str().unwrap()).await;
        Self { stream: stream.unwrap_or_else(|refused| panic!("{refused:?}")) }
    }

    pub async fn says(&mut self, channel: u8, content: &[u8]) {
        let piece = [&[channel], &(content.len() as u32).to_be_bytes()[..], content].concat();
        self.stream.write_all(&piece).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    pub async fn word(&mut self, word: Value) {
        self.says(3, word.to_string().as_bytes()).await;
    }

    /// The next piece, `None` at the end of the stream.
    pub async fn hears(&mut self) -> Option<(u8, Vec<u8>)> {
        soon(heard(&mut self.stream)).await
    }

    /// The next piece, which is a word.
    pub async fn told(&mut self) -> Value {
        let (channel, content) = self.hears().await.expect("a word");
        assert_eq!(channel, 3, "{content:?}");
        serde_json::from_slice(&content).unwrap()
    }
}

pub async fn heard(from: &mut (impl AsyncReadExt + Unpin)) -> Option<(u8, Vec<u8>)> {
    let channel = from.read_u8().await.ok()?;
    let mut content = vec![0; from.read_u32().await.ok()? as usize];
    from.read_exact(&mut content).await.ok()?;
    Some((channel, content))
}
