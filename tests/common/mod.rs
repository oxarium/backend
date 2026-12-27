//! Test harness: every test gets a fresh, migrated Postgres database and an
//! in-process router (no network), driven with `tower::ServiceExt::oneshot`.
//! The schema is migrated by the `TEST_DATABASE_URL` role (owner) and the
//! application runs as the DML-only runtime role `oxarium_test_runtime`, like
//! production. Fleet tests also start the real agent listener (TLS) on an
//! ephemeral port and talk to it with [`agent::SimAgent`].
//!
//! Requires `TEST_DATABASE_URL` pointing at a Postgres role allowed to create
//! databases and roles, e.g. the compose instance:
//! `postgres://oxarium:<POSTGRES_PASSWORD>@127.0.0.1:5480/postgres`
//! (`scripts/test.sh` sets it from `.env`).

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod agent;
pub mod authenticator;
pub mod catalogue;
pub mod data_api;
pub mod github;
pub mod http_router;
pub mod memory;
pub mod providers;
pub mod router;
pub mod routes;
pub mod s3;
pub mod server;
pub mod sign_in_host;
pub mod stack;
pub mod web;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use http::{HeaderMap, Method, Request, StatusCode};
use oxarium_backend::config::Config;
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

pub const ORIGIN_OK: &str = "http://localhost:5180";
pub const SETUP_TOKEN: &str = "test-setup-token-6f1d2c";
pub const PASSWORD: &str = "correct horse battery staple";
pub const OWNER_EMAIL: &str = "owner@example.com";
pub const RUNTIME_ROLE: &str = "oxarium_test_runtime";
const RUNTIME_PASSWORD: &str = "oxarium-test-runtime-6b0e";

#[derive(Clone)]
pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    /// The application's pool (runtime role: DML only).
    pub db: oxarium_backend::pool::Db,
    /// The schema owner's pool on the same database.
    pub owner_db: PgPool,
    pub peer: SocketAddr,
}

/// The agent listener of a [`TestApp`], on 127.0.0.1:<ephemeral>.
pub struct Fleet {
    pub addr: SocketAddr,
    pub ca: rustls::pki_types::CertificateDer<'static>,
    pub pin: String,
}

fn admin_url() -> String {
    std::env::var("TEST_DATABASE_URL").expect(
        "TEST_DATABASE_URL must point at a Postgres superuser connection, \
         e.g. postgres://oxarium:<password>@127.0.0.1:5480/postgres (see scripts/test.sh)",
    )
}

fn database_url(admin: &str, db: &str) -> String {
    let (base, _) = admin.rsplit_once('/').expect("TEST_DATABASE_URL has no database path");
    format!("{base}/{db}")
}

/// `admin` with the runtime role's credentials and database `db`.
fn runtime_url(admin: &str, db: &str) -> String {
    let (scheme, rest) = admin.split_once("://").expect("TEST_DATABASE_URL scheme");
    let (_, host_and_path) = rest.rsplit_once('@').expect("TEST_DATABASE_URL has credentials");
    let (host, _) = host_and_path.split_once('/').expect("TEST_DATABASE_URL has a database path");
    format!("{scheme}://{RUNTIME_ROLE}:{RUNTIME_PASSWORD}@{host}/{db}")
}

/// The template's name for the current migration set: adding or editing a
/// migration changes it, so a stale template is never copied.
fn template_name() -> String {
    // FNV-1a over every migration's version and checksum.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for m in oxarium_backend::MIGRATOR.iter() {
        for byte in m.version.to_le_bytes().iter().chain(m.checksum.iter()) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("oxarium_test_template_{hash:016x}")
}

async fn is_template(conn: &mut PgConnection, name: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1 AND datistemplate)")
        .bind(name)
        .fetch_one(conn)
        .await
        .expect("look up the test template")
}

/// Returns the migrated template database, building it on first use. Test
/// threads and test binaries share it; an advisory lock lets one build it.
/// It is built under another name and renamed when complete, so a crashed
/// build is never copied. Older templates are dropped.
/// When this test process made its first test database (ms since the epoch).
static PROCESS_START_MS: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
});
static SWEPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Once per test process: drops the test databases of earlier processes
/// (their names carry a v7 UUID, so their creation time). Test binaries run
/// one after another and few drop their databases, so without this a full
/// suite fills the test Postgres' 2 GB tmpfs (~16 MB each) and every test
/// after that point fails to create or connect. A plain
/// DROP leaves a database that still has sessions alone.
async fn sweep_earlier_databases(conn: &mut PgConnection) {
    let start = *PROCESS_START_MS;
    if SWEPT.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE datname LIKE 'oxarium\\_test\\_%' \
           AND datname NOT LIKE 'oxarium\\_test\\_template\\_%' AND NOT datistemplate",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for name in names {
        let Some(id) = name.strip_prefix("oxarium_test_").and_then(|s| Uuid::try_parse(s).ok()) else { continue };
        let Some(ts) = id.get_timestamp().map(|t| t.to_unix()) else { continue };
        let created_ms = ts.0.saturating_mul(1000) + u64::from(ts.1 / 1_000_000);
        if created_ms + 1000 < start {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}")))
                .execute(&mut *conn)
                .await
                .ok();
        }
    }
}

async fn ensure_template(conn: &mut PgConnection, admin: &str) -> String {
    let name = template_name();
    if is_template(conn, &name).await {
        return name;
    }
    let exec = |sql: String| sqlx::raw_sql(sqlx::AssertSqlSafe(sql));
    sqlx::query("SELECT pg_advisory_lock(746_182_701)").execute(&mut *conn).await.expect("template lock");
    if !is_template(conn, &name).await {
        let building = format!("{name}_build");
        exec(format!("DROP DATABASE IF EXISTS {building} WITH (FORCE)")).execute(&mut *conn).await.unwrap();
        exec(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")).execute(&mut *conn).await.unwrap();
        exec(format!("CREATE DATABASE {building}")).execute(&mut *conn).await.expect("create template");
        let owner = PgPool::connect(&database_url(admin, &building)).await.expect("template pool");
        oxarium_backend::MIGRATOR.run(&owner).await.expect("migrate the template");
        sqlx::query("SELECT oxarium_grant_runtime($1::name)")
            .bind(RUNTIME_ROLE)
            .execute(&owner)
            .await
            .expect("grant the runtime role on the template");
        owner.close().await;
        exec(format!("ALTER DATABASE {building} RENAME TO {name}")).execute(&mut *conn).await.unwrap();
        exec(format!("ALTER DATABASE {name} IS_TEMPLATE true")).execute(&mut *conn).await.unwrap();
        let old: Vec<String> = sqlx::query_scalar(
            "SELECT datname::text FROM pg_database WHERE datname LIKE 'oxarium\\_test\\_template\\_%' AND datname <> $1",
        )
        .bind(&name)
        .fetch_all(&mut *conn)
        .await
        .unwrap();
        for db in old {
            exec(format!("ALTER DATABASE {db} IS_TEMPLATE false; DROP DATABASE IF EXISTS {db} WITH (FORCE)"))
                .execute(&mut *conn)
                .await
                .ok();
        }
    }
    sqlx::query("SELECT pg_advisory_unlock(746_182_701)").execute(&mut *conn).await.expect("template unlock");
    name
}

pub fn base_env(database_url: &str) -> HashMap<String, String> {
    let key = data_encoding::BASE64.encode(&[7u8; 32]);
    HashMap::from([
        ("DATABASE_URL".to_owned(), database_url.to_owned()),
        ("ENCRYPTION_KEY".to_owned(), key),
        ("SETUP_TOKEN".to_owned(), SETUP_TOKEN.to_owned()),
        ("COOKIE_SECURE".to_owned(), "false".to_owned()),
        ("ALLOWED_ORIGINS".to_owned(), ORIGIN_OK.to_owned()),
        ("PUBLIC_DASHBOARD_URL".to_owned(), ORIGIN_OK.to_owned()),
        ("DB_MAX_CONNECTIONS".to_owned(), "5".to_owned()),
        // A loaded CI host can stall Postgres I/O for seconds; the 30 s
        // default would turn that into 503s that no test is about.
        ("REQUEST_TIMEOUT_SECS".to_owned(), "120".to_owned()),
        ("LOG_FORMAT".to_owned(), "json".to_owned()),
        // WS-04 has its own tests (`REQUIRE_MFA=true`); elsewhere fixtures
        // would need TOTP for every owner.
        ("REQUIRE_MFA".to_owned(), "false".to_owned()),
        // Only read (no test binds it): without it the Data API cannot be switched on.
        ("DATA_ADDR".to_owned(), "127.0.0.1:18444".to_owned()),
        // No test asks the public one.
        ("APPS_CATALOG_URL".to_owned(), "off".to_owned()),
        ("RELEASES_URL".to_owned(), "off".to_owned()),
    ])
}

/// Cloud mode (`OXARIUM_EDITION=cloud`): for tests of the hosted cloud's routes (admin
/// console, plans, multi-server management, shards).
pub fn cloud(env: &mut HashMap<String, String>) {
    env.insert("OXARIUM_EDITION".to_owned(), "cloud".to_owned());
}

/// A request that goes with whoever waits for its answer.
struct Asked(tokio::task::JoinHandle<Result<http::Response<Body>, std::convert::Infallible>>);

impl Drop for Asked {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl TestApp {
    pub async fn spawn() -> Self {
        Self::spawn_with(|_| {}).await
    }

    /// A test app in cloud mode.
    pub async fn spawn_cloud() -> Self {
        Self::spawn_with(cloud).await
    }

    pub async fn spawn_with(customize: impl FnOnce(&mut HashMap<String, String>)) -> Self {
        let admin = admin_url();
        let name = format!("oxarium_test_{}", Uuid::now_v7().simple());
        let mut conn = PgConnection::connect(&admin).await.expect("connect TEST_DATABASE_URL");
        // Shared by every test database; created once (concurrently safe).
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DO $$ BEGIN CREATE ROLE {RUNTIME_ROLE} LOGIN PASSWORD '{RUNTIME_PASSWORD}' NOSUPERUSER NOCREATEDB \
             NOCREATEROLE; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$"
        )))
        .execute(&mut conn)
        .await
        .expect("create runtime role");
        sweep_earlier_databases(&mut conn).await;
        // A file copy of the migrated template: no migrations per test.
        let template = ensure_template(&mut conn, &admin).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} TEMPLATE {template} STRATEGY FILE_COPY")))
            .execute(&mut conn)
            .await
            .expect("create test database");
        conn.close().await.ok();

        let mut env = base_env(&runtime_url(&admin, &name));
        env.insert("MIGRATION_DATABASE_URL".to_owned(), database_url(&admin, &name));
        customize(&mut env);
        // A pool size for the whole run (e.g. the self-host default), over each test's own.
        if let Ok(n) = std::env::var("OXA_TEST_DB_MAX_CONNECTIONS") {
            env.insert("DB_MAX_CONNECTIONS".to_owned(), n);
        }
        // Platform billing exists only in cloud mode; a test that turns it on is a cloud test.
        if env.get("PLATFORM_BILLING").is_some_and(|v| v == "on") {
            env.entry("OXARIUM_EDITION".to_owned()).or_insert_with(|| "cloud".to_owned());
        }
        let mut config = Config::from_lookup(|k| env.get(k).cloned()).expect("test config");
        // As Config::from_env keeps the whole environment (instance settings rebuild from it).
        config.settings_env =
            env.iter().filter(|(_, v)| !v.trim().is_empty()).map(|(k, v)| (k.clone(), v.trim().to_owned())).collect();
        // Generous: a busy shared host can stall new connections for seconds.
        let wait = std::time::Duration::from_secs(30);
        let db = oxarium_backend::connect(&config, wait).await.expect("connect test db");
        oxarium_backend::prepare_database(&config, &db, wait).await.expect("migrate and grant");
        let owner_db = PgPool::connect(&database_url(&admin, &name)).await.expect("owner pool");
        // Cheap Argon2 parameters keep the suite fast; production uses OWASP's. A test that
        // needs hashing to take time sets `TEST_ARGON2` to `memory KiB,passes,slots`.
        let (m_cost, t_cost, slots) = env
            .get("TEST_ARGON2")
            .and_then(|v| {
                let n: Vec<u32> = v.split(',').filter_map(|x| x.trim().parse().ok()).collect();
                (n.len() == 3).then(|| (n[0], n[1], n[2] as usize))
            })
            .unwrap_or((64, 1, 4));
        let passwords = PasswordService::with_params(slots, m_cost, t_cost, 1).await.expect("password service");
        let state = AppState::new(config, db.clone(), passwords).await.expect("state");
        let router = oxarium_backend::http::router(state.clone());
        Self { state, router, db, owner_db, peer: "127.0.0.1:40000".parse().unwrap() }
    }

    /// Starts the agent listener and the LISTEN/NOTIFY fan-out (they end
    /// with the test's runtime). The scheduler and health sweeps do not run
    /// on their own: tests call `scheduler::run_pass` / `health::run_once`.
    pub async fn start_fleet(&self) -> Fleet {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(oxarium_backend::fleet::listener::serve(listener, self.state.clone(), std::future::pending()));
        tokio::spawn(oxarium_backend::fleet::hub::run_listener(self.state.clone()));
        let ca = self.state.fleet.ca.cert_der.clone();
        Fleet { addr, ca, pin: self.state.fleet.ca.pin.clone() }
    }

    /// A simulated agent pointed at `fleet`.
    pub fn agent(&self, fleet: &Fleet) -> agent::SimAgent {
        agent::SimAgent::new(fleet.addr, fleet.ca.clone())
    }

    /// Creates a join token for `pool`; returns the full response. In cloud mode through the
    /// API; a self-hosted install has no join-token API, so the token is made the way the
    /// `join-token` command makes it (body: `token`).
    pub async fn join_token(&self, operator: &Auth, pool: &str) -> Resp {
        if !self.state.config.cloud() {
            let id = Uuid::now_v7();
            let (token, hash) = oxarium_backend::crypto::new_join_token(id).expect("join token");
            let pool = oxarium_backend::domain::Pool::parse(pool).expect("pool");
            oxarium_backend::repo::fleet::insert_join_token(
                &self.db,
                id,
                &hash,
                pool,
                30,
                &oxarium_backend::domain::Actor::system(),
            )
            .await
            .expect("insert join token");
            let body = json!({ "id": id, "token": token });
            return Resp { status: StatusCode::CREATED, headers: http::HeaderMap::new(), text: body.to_string(), body };
        }
        let r = self.post("/v1/admin/join-tokens", operator, json!({ "pool": pool })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r
    }

    /// Joins a node in `pool` (and reports once, so it is ready).
    pub async fn ready_node(&self, fleet: &Fleet, operator: &Auth, pool: &str, hostname: &str) -> agent::SimAgent {
        let token = self.join_token(operator, pool).await.body["token"].as_str().unwrap().to_owned();
        let mut node = self.agent(fleet);
        node.join(&token, hostname).await.assert(201, "");
        node.report(0, json!([]), json!([])).await.assert(200, "");
        node
    }

    pub async fn send(&self, req: Request<Body>) -> Resp {
        self.send_from(self.peer, req).await
    }

    pub async fn send_from(&self, peer: SocketAddr, mut req: Request<Body>) -> Resp {
        req.extensions_mut().insert(PeerAddr(peer));
        // In a task, as on a server: what a task holds is looked at there (`one_each.rs`).
        let mut asked = Asked(tokio::spawn(self.router.clone().oneshot(req)));
        let response = (&mut asked.0).await.expect("the handler").unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp { status, headers, body, text }
    }

    /// Sends a request the way the dashboard (cookie) or a CLI (bearer) would.
    pub async fn call(&self, method: Method, path: &str, auth: &Auth, body: Option<Value>) -> Resp {
        self.send(build(method, path, auth, body)).await
    }

    pub async fn get(&self, path: &str, auth: &Auth) -> Resp {
        self.call(Method::GET, path, auth, None).await
    }
    pub async fn post(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.call(Method::POST, path, auth, Some(body)).await
    }
    pub async fn post_empty(&self, path: &str, auth: &Auth) -> Resp {
        self.call(Method::POST, path, auth, None).await
    }
    pub async fn patch(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.call(Method::PATCH, path, auth, Some(body)).await
    }
    pub async fn put(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.call(Method::PUT, path, auth, Some(body)).await
    }
    pub async fn delete(&self, path: &str, auth: &Auth) -> Resp {
        self.call(Method::DELETE, path, auth, None).await
    }
    pub async fn delete_json(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.call(Method::DELETE, path, auth, Some(body)).await
    }

    /// Opens a link to a file that the console passes on, as a browser does, but without a session.
    pub async fn open_link(&self, url: &str) -> Resp {
        self.ask_for_file(Method::GET, "localhost:5180", url).await
    }

    pub async fn ask_for_file(&self, method: Method, host: &str, url: &str) -> Resp {
        let path = url.strip_prefix(ORIGIN_OK).unwrap_or_else(|| panic!("not a link to the console: {url}"));
        self.send(Request::builder().method(method).uri(path).header(HOST, host).body(Body::empty()).unwrap()).await
    }

    // ------------------------------------------------------------- fixtures

    /// First-run setup: returns the owner's session and workspace id.
    pub async fn setup_owner(&self) -> User {
        let r = self
            .post(
                "/v1/auth/setup",
                &Auth::None,
                json!({
                    "setup_token": SETUP_TOKEN,
                    "email": OWNER_EMAIL,
                    "name": "Olivia Owner",
                    "password": PASSWORD,
                    "workspace_name": "Acme",
                }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        User {
            auth: Auth::Cookie(r.session_cookie().expect("setup sets the session cookie")),
            account_id: r.id_at("/account/id"),
            email: OWNER_EMAIL.to_owned(),
            workspace_id: r.id_at("/workspace/id"),
        }
    }

    /// Invites `email` with `role` into `workspace_id` and accepts as a new account.
    pub async fn add_member(&self, inviter: &Auth, workspace_id: Uuid, email: &str, role: &str) -> User {
        let r = self
            .post(
                &format!("/v1/workspaces/{workspace_id}/invitations"),
                inviter,
                json!({ "email": email, "role": role }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let token = invitation_token(&r);
        let r = self
            .post(
                &format!("/v1/invitations/{token}/accept"),
                &Auth::None,
                json!({ "name": format!("{role} user"), "password": PASSWORD }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let cookie = r.session_cookie().expect("accept signs in");
        let auth = Auth::Cookie(cookie);
        let me = self.get("/v1/me", &auth).await;
        User { auth, account_id: me.id_at("/account/id"), email: email.to_owned(), workspace_id }
    }

    pub async fn login(&self, email: &str, password: &str) -> Resp {
        self.post("/v1/auth/login", &Auth::None, json!({ "email": email, "password": password })).await
    }

    /// Creates a project; returns (project id, production environment id).
    pub async fn create_project(&self, auth: &Auth, workspace_id: Uuid, name: &str) -> (Uuid, Uuid) {
        let r = self.post(&format!("/v1/workspaces/{workspace_id}/projects"), auth, json!({ "name": name })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let project_id = r.id_at("/id");
        let envs = self.get(&format!("/v1/projects/{project_id}/environments"), auth).await;
        assert_eq!(envs.status, StatusCode::OK, "{}", envs.text);
        let production = envs.body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "production")
            .expect("production environment");
        (project_id, production["id"].as_str().unwrap().parse().unwrap())
    }

    pub async fn create_environment(&self, auth: &Auth, project_id: Uuid, name: &str) -> Uuid {
        let r = self.post(&format!("/v1/projects/{project_id}/environments"), auth, json!({ "name": name })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.id_at("/id")
    }

    /// Creates an API token; returns (token id, bearer auth).
    pub async fn create_token(
        &self,
        auth: &Auth,
        workspace_id: Uuid,
        scopes: &[&str],
        project_id: Option<Uuid>,
    ) -> (Uuid, Auth) {
        let mut body = json!({ "name": "ci", "scopes": scopes });
        if let Some(p) = project_id {
            body["project_id"] = json!(p);
        }
        let r = self.post(&format!("/v1/workspaces/{workspace_id}/tokens"), auth, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        (r.id_at("/id"), Auth::Bearer(r.body["token"].as_str().unwrap().to_owned()))
    }
}

pub fn invitation_token(created: &Resp) -> String {
    let url = created.body["accept_url"].as_str().expect("accept_url");
    url.rsplit('/').next().unwrap().to_owned()
}

#[derive(Clone, Debug)]
pub enum Auth {
    None,
    Cookie(String),
    Bearer(String),
}

#[derive(Clone, Debug)]
pub struct User {
    pub auth: Auth,
    pub account_id: Uuid,
    pub email: String,
    pub workspace_id: Uuid,
}

/// A body of which nothing ever arrives.
pub fn never_comes() -> Body {
    Body::from_stream(futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>())
}

pub fn build(method: Method, path: &str, auth: &Auth, body: Option<Value>) -> Request<Body> {
    let unsafe_method = !matches!(method, Method::GET | Method::HEAD);
    let mut req = Request::builder().method(method).uri(path);
    match auth {
        Auth::None => {}
        Auth::Cookie(value) => req = req.header(COOKIE, format!("sid={value}")),
        Auth::Bearer(token) => req = req.header(AUTHORIZATION, format!("Bearer {token}")),
    }
    if unsafe_method && !matches!(auth, Auth::Bearer(_)) {
        req = req.header(ORIGIN, ORIGIN_OK);
    }
    let body = match body {
        Some(value) => {
            req = req.header(CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    req.body(body).unwrap()
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub text: String,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }

    pub fn id_at(&self, pointer: &str) -> Uuid {
        self.body
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no id at {pointer}: {}", self.text))
            .parse()
            .unwrap()
    }

    pub fn set_cookie_header(&self) -> Option<String> {
        self.headers.get(SET_COOKIE).map(|v| v.to_str().unwrap().to_owned())
    }

    /// Value of the `sid` cookie set by this response (None if absent or cleared).
    pub fn session_cookie(&self) -> Option<String> {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == "sid" || *k == "__Host-sid")
            .map(|(_, v)| v.to_owned())
            .filter(|v| !v.is_empty())
    }

    #[track_caller]
    pub fn assert(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "unexpected status; body: {}", self.text);
        if !code.is_empty() {
            assert_eq!(self.code(), code, "unexpected code; body: {}", self.text);
        }
    }

    #[track_caller]
    pub fn ok(&self) {
        assert!(self.status.is_success(), "expected success, got {}: {}", self.status, self.text);
    }
}

/// Current TOTP code for a base32 secret.
pub fn totp_now(secret_b32: &str) -> String {
    let secret = oxarium_backend::totp::decode_secret(secret_b32).expect("valid secret");
    oxarium_backend::totp::generate(secret, oxarium_backend::totp::now_unix()).unwrap()
}

/// A browser goes on from our refresh page to the app as it would from the `303` that the page
/// replaces (auth.md "Pages"): for the tests' apps (`https://app.example.test`, loopback `http`)
/// such a page becomes that `303`, marked with `x-test-refreshed` for the tests that look at the
/// page itself. Pages that refresh elsewhere (a provider) stay as they are.
pub fn follow_app_refresh(status: StatusCode, headers: &mut HeaderMap, body: &str) -> StatusCode {
    const MARKER: &str = "<meta http-equiv=\"refresh\" content=\"0;url=";
    if status != StatusCode::OK || headers.contains_key(http::header::LOCATION) {
        return status;
    }
    let Some(start) = body.find(MARKER).map(|i| i + MARKER.len()) else { return status };
    let Some(end) = body[start..].find('"') else { return status };
    let url = body[start..start + end].replace("&#39;", "'").replace("&quot;", "\"").replace("&amp;", "&");
    let app = ["https://app.example.test/", "http://localhost:3000/"];
    if !app.iter().any(|origin| url.starts_with(origin)) {
        return status;
    }
    headers.insert(http::header::LOCATION, url.parse().unwrap());
    headers.insert("x-test-refreshed", http::HeaderValue::from_static("1"));
    StatusCode::SEE_OTHER
}
