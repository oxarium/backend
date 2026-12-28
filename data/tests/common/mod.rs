//! What the tests of the whole service share: projects on a Postgres that trusts `postgres` on loopback
//! (`OXA_DATA_TEST_PG=host:port`), reached without a DB router, and requests to them.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use http_body_util::BodyExt;
use hyper::Request;
use hyper::header::HeaderMap;
use oxa_data::conn::{self, Conn, ConnError};
use oxa_data::pool::Dial;
use oxa_data::revocations::{Answer, Revocations};
use oxa_data::run::Cancel;
use oxa_data::server::{Connect, Login, Service};
use oxa_data::snapshot::{Routes, Snapshot};
use oxa_data::wire::frontend;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// The Postgres of the tests. Without one a test does nothing, but in CI it fails: nothing is skipped there.
pub fn pg() -> Option<String> {
    let addr = std::env::var("OXA_DATA_TEST_PG").ok();
    if addr.is_none() {
        assert!(std::env::var_os("CI").is_none(), "OXA_DATA_TEST_PG is not set, and in CI no test may be skipped");
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
    }
    addr
}

/// The secret key of every project here.
pub const SECRET: &str = "oxs_common_test_key";

pub struct Direct {
    addr: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = conn::open(self.addr.parse().unwrap(), oxa_data::Receive::Little).await?;
        Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", "oxa-data-test")])
            .await
    }
}

pub struct DirectCancel {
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

pub struct Straight {
    addr: String,
    cancel: Arc<DirectCancel>,
}

impl Connect for Straight {
    type D = Direct;
    type C = DirectCancel;

    fn dialer(&self, _db_ref: &str, _login: Login) -> Direct {
        Direct { addr: self.addr.clone() }
    }

    fn canceller(&self) -> Arc<DirectCancel> {
        self.cancel.clone()
    }
}

/// A connection of the test's own.
pub async fn admin(addr: &str) -> Conn<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap()
}

/// The API's roles, the version it asks for and the function a level calls past its cap. As on a server nobody
/// but the superuser lists what is prepared.
pub async fn platform(admin: &mut Conn<TcpStream>) {
    let sql = "DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE service_role NOLOGIN BYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE test_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        REVOKE ALL ON pg_prepared_statements FROM PUBLIC; REVOKE ALL ON FUNCTION pg_prepared_statement() FROM PUBLIC; \
        CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:1'$$; \
        CREATE SCHEMA IF NOT EXISTS auth; GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role";
    run_sql(admin, sql).await;
    run_sql(admin, oxa_data::plan::EMBED_TOO_LARGE_SQL).await;
}

/// An empty schema that the API may expose, open to its roles.
pub async fn schema(admin: &mut Conn<TcpStream>, name: &str) {
    run_sql(
        admin,
        &format!(
            "DROP SCHEMA IF EXISTS {name} CASCADE; CREATE SCHEMA {name} AUTHORIZATION test_owner; \
             GRANT USAGE ON SCHEMA {name} TO anon, authenticated, service_role"
        ),
    )
    .await;
}

pub async fn run_sql(admin: &mut Conn<TcpStream>, sql: &str) {
    let error = admin.simple(sql).await.unwrap();
    assert!(error.is_none(), "{error:?}");
}

/// Signs access tokens of the projects here.
pub struct Signer {
    pair: EcdsaKeyPair,
}

impl Signer {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self { pair: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap() }
    }

    fn jwk(&self) -> Value {
        let point = self.pair.public_key().as_ref();
        json!({ "kid": "k1", "kty": "EC", "crv": "P-256", "x": BASE64URL_NOPAD.encode(&point[1..33]),
                "y": BASE64URL_NOPAD.encode(&point[33..]) })
    }

    /// A token of project `name`, good for an hour, with `metadata` as the text of its `user_metadata`.
    pub fn token(&self, name: &str, metadata: &str) -> String {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let claims = format!(
            r#"{{"iss":"https://{name}.apps.test/auth/v1","aud":"authenticated","iat":{now},"exp":{},"sub":"u1","session_id":"s1","role":"authenticated","user_metadata":{metadata}}}"#,
            now + 3600
        );
        let header = BASE64URL_NOPAD.encode(br#"{"alg":"ES256","kid":"k1"}"#);
        let signed = format!("{header}.{}", BASE64URL_NOPAD.encode(claims.as_bytes()));
        let signature = self.pair.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        format!("{signed}.{}", BASE64URL_NOPAD.encode(signature.as_ref()))
    }
}

/// A service with a project for each of `names` (its host is `<name>.apps.test`, its publishable key
/// `pk<name>`), all on the same database and exposing `schema`, with `pool` connections each.
pub fn service(addr: &str, schema: &str, names: &[&str], pool: usize, signer: &Signer) -> Arc<Service<Straight>> {
    service_with(addr, schema, names, pool, signer, &json!({}))
}

/// The same with time limits of their own (`timeouts_ms` of the settings).
pub fn service_with(
    addr: &str,
    schema: &str,
    names: &[&str],
    pool: usize,
    signer: &Signer,
    timeouts: &Value,
) -> Arc<Service<Straight>> {
    let revocations = Arc::new(RwLock::new(Revocations::new()));
    revocations
        .write()
        .unwrap()
        .apply(serde_json::from_value::<Answer>(json!({ "seq": 0, "entries": [] })).unwrap(), 0);
    let service = Arc::new(Service::new(straight(addr), revocations).with_pool_data(pool));
    service.set_routes(Routes::new(snapshot(schema, names, signer, timeouts)));
    service
}

/// Connections to `addr` itself, without a DB router.
pub fn straight(addr: &str) -> Straight {
    Straight { addr: addr.to_owned(), cancel: Arc::new(DirectCancel { addr: addr.to_owned() }) }
}

/// What the control plane says of these projects.
pub fn snapshot(schema: &str, names: &[&str], signer: &Signer, timeouts: &Value) -> Snapshot {
    let sha = HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, SECRET.as_bytes()).as_ref());
    let project = |name: &&str| {
        json!({
            "ref": format!("db{name}"), "project_id": format!("p{name}"), "environment_id": format!("e{name}"),
            "host": format!("{name}.apps.test"), "path": "", "issuer": format!("https://{name}.apps.test/auth/v1"),
            "publishable_key": format!("pk{name}"), "secret_keys": [{ "sha256": sha, "expires_at": null }],
            "jwks": [signer.jwk()],
            "settings": { "schemas": [schema], "max_rows": 1000, "anon_exact_count": true, "timeouts_ms": timeouts,
                          "realtime": true },
            "memory_bytes": 268_435_456
        })
    };
    let databases: Vec<Value> = names.iter().map(project).collect();
    serde_json::from_value(json!({ "generation": 1, "db_routers": [], "databases": databases })).unwrap()
}

/// One request to project `name` and its whole answer.
pub async fn ask(
    service: &Service<Straight>,
    name: &str,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> (u16, HeaderMap, Bytes) {
    let mut req = Request::builder().method(method).uri(uri).header("host", format!("{name}.apps.test"));
    if !headers.iter().any(|h| h.0 == "apikey") {
        req = req.header("apikey", format!("pk{name}"));
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let answer = service.handle(req.body(http_body_util::Full::new(body.into())).unwrap()).await.unwrap();
    let (head, body) = answer.into_parts();
    (head.status.as_u16(), head.headers, body.collect().await.unwrap().to_bytes())
}

static PLATFORM: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// A schema of its own for a test, and a service that exposes it as project `a`.
pub async fn project(schema: &str, sql: &str, pool: usize) -> Option<(Conn<TcpStream>, Arc<Service<Straight>>)> {
    let addr = pg()?;
    let mut admin = self::admin(&addr).await;
    PLATFORM
        .get_or_init(|| async {
            platform(&mut self::admin(&addr).await).await;
        })
        .await;
    self::schema(&mut admin, schema).await;
    run_sql(&mut admin, &format!("SET search_path = {schema}; {sql}; RESET search_path")).await;
    let service = service(&addr, schema, &["a"], pool, &Signer::new());
    // Loaded before anything is measured or timed.
    let (status, _, _) = ask(&service, "a", "GET", "/rest/v1/nothing", &[], "").await;
    assert!(matches!(status, 404 | 503), "{status}");
    Some((admin, service))
}

/// The answer's body as JSON, or its text where it is none.
pub fn value(body: &Bytes) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body).into_owned()))
}
