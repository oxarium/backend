//! The HTTP server straight on a Postgres, for measuring it beside PostgREST (no DB router, no
//! control plane: the snapshot is built here, the revocations are empty).
//!
//! `direct <postgres host:port> <login> <listen addr> <pool> <schema>`; requests need
//! `Host: bench.local` and `apikey: bench`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::{Bytes, BytesMut};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use oxa_data::conn::{Conn, ConnError};
use oxa_data::pool::Dial;
use oxa_data::revocations::{Answer, Revocations};
use oxa_data::run::Cancel;
use oxa_data::server::{Connect, Login, Service};
use oxa_data::snapshot::{Routes, Snapshot};
use oxa_data::wire::frontend;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

struct Direct {
    addr: String,
    login: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        stream.set_nodelay(true)?;
        Conn::start(stream, &[("user", &self.login), ("database", "postgres"), ("application_name", "oxa-data")]).await
    }
}

struct DirectCancel {
    addr: String,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<SocketAddr>) {
        let mut buf = BytesMut::new();
        frontend::cancel_request(&mut buf, &key).unwrap();
        if let Ok(mut s) = TcpStream::connect(&self.addr).await {
            let _ = s.write_all(&buf).await;
        }
    }
}

struct Straight {
    addr: String,
    login: String,
    cancel: DirectCancel,
}

impl Connect for Straight {
    type D = Direct;
    type C = DirectCancel;

    fn dialer(&self, _db_ref: &str, _login: Login) -> Direct {
        Direct { addr: self.addr.clone(), login: self.login.clone() }
    }

    fn canceller(&self) -> &DirectCancel {
        &self.cancel
    }
}

fn main() {
    // Warnings to stderr: a schema cache that does not load is otherwise only a 503.
    tracing_subscriber::fmt().with_writer(std::io::stderr).with_max_level(tracing::Level::WARN).init();
    let args: Vec<String> = std::env::args().collect();
    let [_, pg, login, listen, pool, schema] = args.as_slice() else {
        eprintln!("direct <postgres host:port> <login> <listen addr> <pool> <schema>");
        std::process::exit(2);
    };
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 4));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(threads).enable_all().build().unwrap();
    rt.block_on(serve(pg.clone(), login.clone(), listen.parse().unwrap(), pool.parse().unwrap(), schema.clone()));
}

async fn serve(pg: String, login: String, listen: SocketAddr, pool: usize, schema: String) {
    let snapshot: Snapshot = serde_json::from_value(json!({
        "generation": 1, "db_routers": [],
        "databases": [{
            "ref": "bench", "project_id": "p", "environment_id": "e", "host": "bench.local", "path": "",
            "issuer": "https://bench.local/auth/v1", "publishable_key": "bench", "secret_keys": [], "jwks": [],
            "settings": { "schemas": [schema], "max_rows": 1000, "anon_exact_count": true },
            "memory_bytes": 1_073_741_824u64
        }]
    }))
    .unwrap();
    let revocations = Arc::new(RwLock::new(Revocations::new()));
    revocations
        .write()
        .unwrap()
        .apply(serde_json::from_value::<Answer>(json!({ "seq": 0, "entries": [] })).unwrap(), 0);
    let connect = Straight { addr: pg.clone(), login, cancel: DirectCancel { addr: pg } };
    let service = Arc::new(Service::new(connect, revocations).with_pool_data(pool));
    service.set_routes(Routes::new(snapshot));
    let listener = tokio::net::TcpListener::bind(listen).await.unwrap();
    eprintln!("direct: serving on {listen}");
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        let _ = tcp.set_nodelay(true);
        let service = service.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let service = service.clone();
                async move { service.handle(req).await }
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
        });
    }
}
