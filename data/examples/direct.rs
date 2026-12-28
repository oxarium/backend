//! The HTTP server straight on a Postgres, for measuring it beside PostgREST and comparing it with Supabase's
//! Realtime (no DB router, no control plane: the snapshot is built here, the revocations are empty).
//!
//! `direct <postgres host:port> <login> <listen addr> <pool> <schema> [projects]`; requests need
//! `Host: bench.local` and `apikey: bench`. With `projects` N above 1 there are N projects, the
//! k-th (1 to N) on `Host: benchk.local` with `apikey: benchk`, reading the database `benchk`. The file that
//! `OXA_DIRECT_JWKS` names has the keys of access tokens, and `OXA_DIRECT_SECRET` is a secret key, if there is to be one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use oxa_data::Receive;
use oxa_data::conn::{self, Conn, ConnError};
use oxa_data::pool::Dial;
use oxa_data::revocations::{Answer, Revocations};
use oxa_data::run::Cancel;
use oxa_data::server::{Connect, Login, Service};
use oxa_data::snapshot::{Routes, Snapshot};
use oxa_data::wire::frontend;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// The service's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

struct Direct {
    addr: String,
    login: String,
    database: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = conn::open(self.addr.parse().unwrap(), Receive::here()).await?;
        stream.set_nodelay(true)?;
        Conn::start(stream, &[("user", &self.login), ("database", &self.database), ("application_name", "oxa-data")])
            .await
    }
}

struct DirectCancel {
    addr: String,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<SocketAddr>) {
        let buf = frontend::cancel_request(&key).unwrap();
        if let Ok(mut s) = TcpStream::connect(&self.addr).await {
            let _ = s.write_all(&buf).await;
        }
    }
}

struct Straight {
    addr: String,
    login: String,
    cancel: Arc<DirectCancel>,
}

impl Connect for Straight {
    type D = Direct;
    type C = DirectCancel;

    fn dialer(&self, db_ref: &str, _login: Login) -> Direct {
        let database = if db_ref == "bench" { "postgres".to_owned() } else { db_ref.to_owned() };
        Direct { addr: self.addr.clone(), login: self.login.clone(), database }
    }

    fn canceller(&self) -> Arc<DirectCancel> {
        self.cancel.clone()
    }
}

fn main() {
    // Warnings to stderr: a schema cache that does not load is otherwise only a 503.
    tracing_subscriber::fmt().with_writer(std::io::stderr).with_max_level(tracing::Level::WARN).init();
    let args: Vec<String> = std::env::args().collect();
    let (pg, login, listen, pool, schema, projects) = match args.as_slice() {
        [_, pg, login, listen, pool, schema] => (pg, login, listen, pool, schema, 1),
        [_, pg, login, listen, pool, schema, n] => (pg, login, listen, pool, schema, n.parse().unwrap()),
        _ => {
            eprintln!("direct <postgres host:port> <login> <listen addr> <pool> <schema> [projects]");
            std::process::exit(2);
        }
    };
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 4));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(threads).enable_all().build().unwrap();
    let at = listen.parse().unwrap();
    rt.block_on(serve(pg.clone(), login.clone(), at, pool.parse().unwrap(), schema.clone(), projects));
}

async fn serve(pg: String, login: String, listen: SocketAddr, pool: usize, schema: String, projects: usize) {
    let names: Vec<String> =
        if projects <= 1 { vec!["bench".to_owned()] } else { (1..=projects).map(|k| format!("bench{k}")).collect() };
    let jwks = std::env::var_os("OXA_DIRECT_JWKS").map(|file| std::fs::read(file).unwrap());
    let jwks =
        jwks.map_or(json!([]), |jwks| serde_json::from_slice::<serde_json::Value>(&jwks).unwrap()["keys"].take());
    let secrets = std::env::var("OXA_DIRECT_SECRET").map_or(json!([]), |secret| {
        let hash = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
        json!([{ "sha256": data_encoding::HEXLOWER.encode(hash.as_ref()), "expires_at": null }])
    });
    let databases: Vec<serde_json::Value> = names
        .iter()
        .map(|name| {
            json!({
                "ref": name, "project_id": format!("p-{name}"), "environment_id": format!("e-{name}"),
                "host": format!("{name}.local"), "path": "",
                "issuer": format!("https://{name}.local/auth/v1"), "publishable_key": name, "secret_keys": secrets,
                "jwks": jwks,
                "settings": { "schemas": [&schema], "max_rows": 1000, "anon_exact_count": true, "realtime": true },
                "memory_bytes": 1_073_741_824u64
            })
        })
        .collect();
    let snapshot: Snapshot =
        serde_json::from_value(json!({ "generation": 1, "db_routers": [], "databases": databases })).unwrap();
    let revocations = Arc::new(RwLock::new(Revocations::new()));
    revocations
        .write()
        .unwrap()
        .apply(serde_json::from_value::<Answer>(json!({ "seq": 0, "entries": [] })).unwrap(), 0);
    let connect = Straight { addr: pg.clone(), login, cancel: Arc::new(DirectCancel { addr: pg }) };
    let service = Arc::new(Service::new(connect, revocations).with_pool_data(pool));
    service.set_routes(Routes::new(snapshot));
    let listener = oxa_data::listen(listen, Receive::here()).unwrap();
    eprintln!("direct: serving on {listen}");
    oxa_data::listener::serve(listener, service, std::future::pending()).await;
}
