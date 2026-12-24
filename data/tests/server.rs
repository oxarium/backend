//! The HTTP side against a real Postgres (`OXA_DATA_TEST_PG`, as `pg18.rs`; nothing tested without
//! it): a request from the address to its rows, the keys and roles, a closed table that answers as
//! a missing one, and the answers before the service is ready.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::{Bytes, BytesMut};
use data_encoding::HEXLOWER;
use http_body_util::BodyExt;
use hyper::Request;
use oxa_data::conn::{Conn, ConnError};
use oxa_data::pool::Dial;
use oxa_data::revocations::{Answer, Revocations};
use oxa_data::run::Cancel;
use oxa_data::server::{Connect, Login, Service};
use oxa_data::snapshot::{Routes, Snapshot};
use oxa_data::wire::frontend;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const SECRET: &str = "oxs_server_test_key";

struct Direct {
    addr: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", "oxa-server-test")])
            .await
    }
}

struct DirectCancel {
    addr: String,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<SocketAddr>) {
        let mut buf = BytesMut::new();
        frontend::cancel_request(&mut buf, &key).unwrap();
        let mut s = TcpStream::connect(&self.addr).await.unwrap();
        s.write_all(&buf).await.unwrap();
    }
}

struct Straight {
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

fn snapshot() -> Snapshot {
    let sha = HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, SECRET.as_bytes()).as_ref());
    serde_json::from_value(json!({
        "generation": 1,
        "db_routers": [],
        "databases": [{
            "ref": "db1", "project_id": "p1", "environment_id": "e1",
            "host": "p1.apps.test", "path": "", "issuer": "https://p1.apps.test/auth/v1",
            "publishable_key": "pk1", "secret_keys": [{ "sha256": sha, "expires_at": null }], "jwks": [],
            "settings": { "schemas": ["srv"], "max_rows": 1000, "anon_exact_count": true },
            "memory_bytes": 268_435_456
        }]
    }))
    .unwrap()
}

async fn get(
    service: &Service<Straight>,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> (u16, Value, Option<String>) {
    let mut req = Request::builder().method(method).uri(uri).header("host", "p1.apps.test");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let answer = service.handle(req.body(http_body_util::Full::new(Bytes::new())).unwrap()).await.unwrap();
    let status = answer.status().as_u16();
    let range = answer.headers().get("content-range").map(|v| v.to_str().unwrap().to_owned());
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let value = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() };
    (status, value, range)
}

#[tokio::test]
async fn a_request_goes_from_its_address_to_its_rows() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let stream = TcpStream::connect(&addr).await.unwrap();
    let mut admin = Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap();
    let setup = "DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE service_role NOLOGIN BYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DO $$BEGIN CREATE ROLE srv_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
        DROP SCHEMA IF EXISTS srv CASCADE; CREATE SCHEMA srv AUTHORIZATION srv_owner; \
        GRANT USAGE ON SCHEMA srv TO anon, authenticated, service_role; \
        CREATE TABLE srv.notes (id int8 PRIMARY KEY, body text); INSERT INTO srv.notes VALUES (1, 'a'), (2, 'b'); \
        ALTER TABLE srv.notes ENABLE ROW LEVEL SECURITY; CREATE POLICY everyone ON srv.notes FOR SELECT USING (true); \
        GRANT SELECT ON srv.notes TO anon, authenticated, service_role; \
        CREATE TABLE srv.closed (id int8); GRANT SELECT ON srv.closed TO anon, service_role; \
        CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:1'$$";
    assert!(admin.simple(setup).await.unwrap().is_none(), "setup");
    // The function a level calls past its cap; the platform applies it with the API's roles.
    let embed = format!(
        "CREATE SCHEMA IF NOT EXISTS auth; GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role; {}",
        oxa_data::plan::EMBED_TOO_LARGE_SQL
    );
    assert!(admin.simple(&embed).await.unwrap().is_none(), "embed cap");

    let revocations = Arc::new(RwLock::new(Revocations::new()));
    let connect = Straight { addr: addr.clone(), cancel: Arc::new(DirectCancel { addr: addr.clone() }) };
    let service = Service::new(connect, revocations.clone());
    let anon = [("apikey", "pk1")];

    // Before the first snapshot, and before the revocations: 503.
    let (status, _, _) = get(&service, "GET", "/rest/v1/notes", &anon).await;
    assert_eq!(status, 503, "no snapshot yet");
    service.set_routes(Routes::new(snapshot()));
    let (status, _, _) = get(&service, "GET", "/rest/v1/notes", &anon).await;
    assert_eq!(status, 503, "no revocations yet");
    revocations
        .write()
        .unwrap()
        .apply(serde_json::from_value::<Answer>(json!({ "seq": 0, "entries": [] })).unwrap(), 0);

    let (status, body, range) = get(&service, "GET", "/rest/v1/notes?select=id,body&order=id", &anon).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!([{ "id": 1, "body": "a" }, { "id": 2, "body": "b" }]));
    assert_eq!(range.as_deref(), Some("0-1/*"));
    let counted = [("apikey", "pk1"), ("prefer", "count=exact")];
    let (_, _, range) = get(&service, "GET", "/rest/v1/notes?offset=1", &counted).await;
    assert_eq!(range.as_deref(), Some("1-1/2"));
    let (status, body, _) = get(&service, "HEAD", "/rest/v1/notes", &anon).await;
    assert_eq!((status, body), (200, Value::Null));

    // A table without RLS is closed to anon: the same answer as one that does not exist.
    let closed = get(&service, "GET", "/rest/v1/closed", &anon).await;
    let missing = get(&service, "GET", "/rest/v1/nothing", &anon).await;
    assert_eq!(closed.0, 404);
    assert_eq!(closed.1["code"], missing.1["code"], "closed and missing answer alike: {} / {}", closed.1, missing.1);
    // The secret key: service_role, which reaches it.
    let (status, body, _) = get(&service, "GET", "/rest/v1/closed", &[("apikey", SECRET)]).await;
    assert_eq!((status, body), (200, json!([])));
    // The secret key from a browser, no key, a wrong key: 401 alike.
    let browser = [("apikey", SECRET), ("origin", "https://example.com")];
    assert_eq!(get(&service, "GET", "/rest/v1/notes", &browser).await.0, 401);
    assert_eq!(get(&service, "GET", "/rest/v1/notes", &[]).await.0, 401);
    assert_eq!(get(&service, "GET", "/rest/v1/notes", &[("apikey", "oxs_wrong")]).await.0, 401);
    // A schema that is not exposed, a write, another address, a bad query.
    assert_eq!(get(&service, "GET", "/rest/v1/notes", &[("apikey", "pk1"), ("accept-profile", "auth")]).await.0, 406);
    assert_eq!(get(&service, "PUT", "/rest/v1/notes", &anon).await.0, 405);
    assert_eq!(get(&service, "GET", "/preview/x/rest/v1/notes", &anon).await.0, 404);
    assert_eq!(get(&service, "GET", "/rest/v1/notes?id=zz.1", &anon).await.0, 400);
    let (status, body, _) = get(&service, "GET", "/healthz", &[]).await;
    assert_eq!((status, &body["generation"]), (200, &json!(1)));

    // The function a level calls past its cap, no longer granted: the project's state says so, and
    // requests answer 503 rather than an error that blames the caller.
    let revoke = "REVOKE EXECUTE ON FUNCTION auth.data_api_embed_too_large() FROM anon; NOTIFY pgrst";
    assert!(admin.simple(revoke).await.unwrap().is_none());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let _ = service.report().take("t", |_| (0, 0));
    let mut answers = Vec::new();
    for _ in 0..3 {
        let (status, body, _) = get(&service, "GET", "/rest/v1/notes", &anon).await;
        answers.push((status, body["code"].clone()));
    }
    assert_eq!(answers.last(), Some(&(503, json!("PGRST002"))), "{answers:?}");
    let report = service.report().take("t", |_| (0, 0));
    let db = report["databases"].as_array().unwrap().iter().find(|d| d.get("error").is_some()).cloned();
    assert_eq!(db.map(|d| d["error"].clone()), Some(json!("embed_function_denied")), "{report}");
    admin.simple("GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon").await.unwrap();

    admin.simple("DROP SCHEMA srv CASCADE; DROP SCHEMA _platform CASCADE").await.unwrap();
    admin.close().await.unwrap();
}
