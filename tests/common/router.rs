//! A fake DB router for the database tests: the router's `control`
//! listener (TLS 1.3, client certificate from the fleet CA with the
//! control-plane SAN, server certificate = the router's service
//! certificate), the JSON preamble, and then:
//! - `trusted`: logs in upstream to the test Postgres as the requested role
//!   with the role's ClientKey from the routes snapshot (SCRAM), answers the
//!   client's startup with `AuthenticationOk`, and pipes bytes;
//! - `relay`: echoes the bytes back (the tunnel tests check the relay, not
//!   SCRAM, which is the real router's job).
//!
//! Databases are provisioned in the test Postgres as `oxdb_<ref>` with roles
//! `oxr_<ref>_<role>` created from the verifiers of the instance spec (what
//! the node agent would do). `scripts/test.sh` drops leftovers.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use oxarium_backend::db::pgwire::PgConn;
use oxarium_backend::db::scram::ClientSecret;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::Value;
use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

use super::agent::cert_der;

/// Where the test Postgres listens and how to reach it as superuser.
#[derive(Clone, Debug)]
pub struct PgTarget {
    pub admin_url: String,
    pub addr: String,
}

impl PgTarget {
    pub fn from_env() -> Self {
        let admin_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let (_, rest) = admin_url.split_once("://").unwrap();
        let (_, host_and_path) = rest.rsplit_once('@').unwrap();
        let addr = host_and_path.split_once('/').unwrap().0.to_owned();
        Self { admin_url, addr }
    }

    pub fn url_for(&self, db: &str) -> String {
        let (base, _) = self.admin_url.rsplit_once('/').unwrap();
        format!("{base}/{db}")
    }
}

pub fn pg_role(db_ref: &str, role: &str) -> String {
    format!("oxr_{db_ref}_{role}")
}

pub fn pg_database(db_ref: &str) -> String {
    format!("oxdb_{db_ref}")
}

#[derive(Default)]
pub struct Seen {
    pub preambles: Vec<Value>,
    pub startup_users: Vec<String>,
}

pub struct FakeRouter {
    pub port: u16,
    listener: Mutex<Option<TcpListener>>,
    pub routes: Arc<Mutex<Value>>,
    pub seen: Arc<Mutex<Seen>>,
    pub connections: Arc<AtomicUsize>,
    refusal: Arc<Mutex<Option<&'static str>>>,
    ended: Arc<Notify>,
    pub pg: PgTarget,
}

impl FakeRouter {
    /// Binds the control port first (the app's `ROUTER_CONTROL_PORT`).
    pub async fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        Self {
            port,
            listener: Mutex::new(Some(listener)),
            routes: Arc::new(Mutex::new(Value::Null)),
            seen: Arc::new(Mutex::new(Seen::default())),
            connections: Arc::new(AtomicUsize::new(0)),
            refusal: Arc::default(),
            ended: Arc::default(),
            pg: PgTarget::from_env(),
        }
    }

    /// Serves with the router's service certificate.
    pub fn start(&self, cert_pem: &str, key: &rcgen::KeyPair, ca: &CertificateDer<'static>) {
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let provider = oxarium_backend::fleet::tls::provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![cert_der(cert_pem)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = self.listener.lock().unwrap().take().expect("started twice");
        let routes = self.routes.clone();
        let seen = self.seen.clone();
        let connections = self.connections.clone();
        let refusal = self.refusal.clone();
        let ended = self.ended.clone();
        let pg = self.pg.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { continue };
                // As the real one: what it says next does not wait until the last of it has arrived.
                tcp.set_nodelay(true).ok();
                let acceptor = acceptor.clone();
                let (routes, seen, connections, pg) = (routes.clone(), seen.clone(), connections.clone(), pg.clone());
                let (ended, refusal) = (ended.clone(), refusal.clone());
                tokio::spawn(async move {
                    connections.fetch_add(1, Ordering::SeqCst);
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let control_plane =
                        tls.get_ref().1.peer_certificates().and_then(|c| c.first()).is_some_and(|der| {
                            der.windows(b"urn:oxarium:control-plane".len()).any(|w| w == b"urn:oxarium:control-plane")
                        });
                    if !control_plane {
                        return;
                    }
                    tokio::select! {
                        _ = serve(tls, routes, seen, pg, refusal) => {}
                        () = ended.notified() => {}
                    }
                });
            }
        });
    }

    /// From now on every login of the platform is answered with this SQLSTATE, as the router does
    /// that knows no such role (`28000`) or whose database does not answer (`57P03`), and the open
    /// sessions end. `None`: it serves again.
    pub fn refuse(&self, sqlstate: Option<&'static str>) {
        *self.refusal.lock().unwrap() = sqlstate;
        self.end_sessions();
    }

    /// Closes every open session, as a router does that is replaced.
    pub fn end_sessions(&self) {
        self.ended.notify_waiters();
    }

    /// Stores the routes snapshot the router agent fetched.
    pub fn set_routes(&self, snapshot: Value) {
        *self.routes.lock().unwrap() = snapshot;
    }

    pub fn preambles(&self) -> Vec<Value> {
        self.seen.lock().unwrap().preambles.clone()
    }

    pub fn startup_users(&self) -> Vec<String> {
        self.seen.lock().unwrap().startup_users.clone()
    }

    /// Creates the database and its roles in the test Postgres from a
    /// postgres instance spec (verifiers as the node gets them).
    pub async fn provision(&self, spec: &Value) {
        let db_ref = spec["ref"].as_str().unwrap();
        let database = pg_database(db_ref);
        let mut admin = PgConnection::connect(&self.pg.admin_url).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")))
            .execute(&mut admin)
            .await
            .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}"))).execute(&mut admin).await.unwrap();
        for role in spec["roles"].as_array().unwrap() {
            let name = pg_role(db_ref, role["name"].as_str().unwrap());
            let verifier = role["verifier"].as_str().unwrap();
            assert!(verifier.starts_with("SCRAM-SHA-256$4096:"), "verifier format: {verifier}");
            assert!(!verifier.contains('\''));
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DO $$ BEGIN CREATE ROLE {name} LOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; \
                 ALTER ROLE {name} LOGIN PASSWORD '{verifier}'"
            )))
            .execute(&mut admin)
            .await
            .unwrap();
        }
        // Inside the database: migration owns DDL, app reads and writes,
        // readonly reads (what the node agent sets up; simplified).
        let names: Vec<&str> = spec["roles"].as_array().unwrap().iter().filter_map(|r| r["name"].as_str()).collect();
        let mut grants = Vec::new();
        for role in names {
            let name = pg_role(db_ref, role);
            match role {
                "migration" => {
                    grants.push(format!("GRANT CREATE, CONNECT ON DATABASE {database} TO {name}"));
                    grants.push(format!("GRANT pg_read_all_data, pg_write_all_data TO {name}"));
                }
                "app" => grants.push(format!("GRANT pg_read_all_data, pg_write_all_data TO {name}")),
                _ => grants.push(format!("GRANT pg_read_all_data TO {name}")),
            }
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(grants.join("; "))).execute(&mut admin).await.unwrap();
        admin.close().await.ok();
        let mut db = PgConnection::connect(&self.pg.url_for(&database)).await.unwrap();
        let writers: Vec<String> = ["app", "migration"]
            .iter()
            .filter(|r| spec["roles"].as_array().unwrap().iter().any(|x| x["name"] == **r))
            .map(|r| pg_role(db_ref, r))
            .collect();
        if !writers.is_empty() {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("GRANT ALL ON SCHEMA public TO {}", writers.join(", "))))
                .execute(&mut db)
                .await
                .unwrap();
        }
        if let Some(schemas) = spec["data_api"]["schemas"].as_array() {
            let schemas: Vec<&str> = schemas.iter().map(|s| s.as_str().unwrap()).collect();
            super::data_api::switch_on(&mut db, &pg_role(db_ref, "migration"), &schemas).await;
        }
        db.close().await.ok();
    }

    /// Updates the roles' verifiers (after a rotation).
    pub async fn update_verifiers(&self, spec: &Value) {
        let db_ref = spec["ref"].as_str().unwrap();
        let mut admin = PgConnection::connect(&self.pg.admin_url).await.unwrap();
        for role in spec["roles"].as_array().unwrap() {
            let name = pg_role(db_ref, role["name"].as_str().unwrap());
            let verifier = role["verifier"].as_str().unwrap();
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("ALTER ROLE {name} PASSWORD '{verifier}'")))
                .execute(&mut admin)
                .await
                .unwrap();
        }
        admin.close().await.ok();
    }

    pub async fn drop_database(&self, db_ref: &str) {
        let mut admin = PgConnection::connect(&self.pg.admin_url).await.unwrap();
        let database = pg_database(db_ref);
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")))
            .execute(&mut admin)
            .await
            .unwrap();
        for role in ["app", "migration", "readonly"] {
            let name = pg_role(db_ref, role);
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {name}"))).execute(&mut admin).await.ok();
        }
        admin.close().await.ok();
    }
}

async fn read_preamble<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Value> {
    let mut line = Vec::new();
    loop {
        let byte = stream.read_u8().await.ok()?;
        if byte == b'\n' {
            break;
        }
        line.push(byte);
        if line.len() > 1024 {
            return None;
        }
    }
    serde_json::from_slice(&line).ok()
}

/// Reads the client's startup message; returns its `user`.
async fn read_startup<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<String> {
    let len = stream.read_u32().await.ok()? as usize;
    let mut body = vec![0u8; len.checked_sub(4)?];
    stream.read_exact(&mut body).await.ok()?;
    let params = body.get(4..)?;
    let mut parts = params.split(|b| *b == 0);
    while let Some(key) = parts.next() {
        let value = parts.next()?;
        if key == b"user" {
            return String::from_utf8(value.to_vec()).ok();
        }
    }
    None
}

fn client_key(routes: &Value, db_ref: &str, role: &str) -> Option<[u8; 32]> {
    let db = routes["databases"].as_array()?.iter().find(|d| d["ref"] == db_ref)?;
    let key = db["roles"][role]["client_key"].as_str()?;
    data_encoding::BASE64.decode(key.as_bytes()).ok()?.try_into().ok()
}

/// Answers with an ErrorResponse, after which a router hangs up.
async fn fatal(tls: &mut (impl AsyncWriteExt + Unpin), sqlstate: &str, message: &str) -> Option<()> {
    let mut fields = Vec::new();
    for (code, value) in [(b'S', "FATAL"), (b'C', sqlstate), (b'M', message)] {
        fields.push(code);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut msg = vec![b'E'];
    msg.extend_from_slice(&((fields.len() + 4) as u32).to_be_bytes());
    msg.extend_from_slice(&fields);
    tls.write_all(&msg).await.ok()?;
    tls.shutdown().await.ok()
}

async fn serve(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    routes: Arc<Mutex<Value>>,
    seen: Arc<Mutex<Seen>>,
    pg: PgTarget,
    refusal: Arc<Mutex<Option<&'static str>>>,
) -> Option<()> {
    let preamble = read_preamble(&mut tls).await?;
    seen.lock().unwrap().preambles.push(preamble.clone());
    let db_ref = preamble["ref"].as_str()?.to_owned();
    match preamble["mode"].as_str()? {
        "relay" => {
            let (mut reader, mut writer) = tokio::io::split(tls);
            tokio::io::copy(&mut reader, &mut writer).await.ok()?;
            writer.shutdown().await.ok()
        }
        "trusted" => {
            let role = preamble["role"].as_str()?.to_owned();
            let user = read_startup(&mut tls).await?;
            seen.lock().unwrap().startup_users.push(user);
            let refusal = *refusal.lock().unwrap();
            if let Some(sqlstate) = refusal {
                fatal(&mut tls, sqlstate, "refused by the test").await?;
                return None;
            }
            let key = client_key(&routes.lock().unwrap(), &db_ref, &role)?;
            let tcp = TcpStream::connect(&pg.addr).await.ok()?;
            tcp.set_nodelay(true).ok()?;
            let mut upstream = PgConn::new(tcp);
            let user = pg_role(&db_ref, &role);
            let database = pg_database(&db_ref);
            if let Err(err) =
                upstream.startup(&[("user", &user), ("database", &database)], Some(ClientSecret::ClientKey(&key))).await
            {
                // An ErrorResponse the console maps like the real router's.
                fatal(&mut tls, "28P01", &format!("upstream login failed: {err}")).await?;
                return None;
            }
            let mut upstream = upstream.into_inner();
            // AuthenticationOk, ReadyForQuery (idle).
            tls.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I']).await.ok()?;
            tokio::io::copy_bidirectional(&mut tls, &mut upstream).await.ok().map(|_| ())
        }
        _ => None,
    }
}

/// The address the fake router listens on.
pub fn control_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}
