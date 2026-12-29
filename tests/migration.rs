//! Imports from Supabase and Vercel (`contract/migration.md`, MG-02–MG-04):
//! a "Supabase" source database in the test Postgres (an `auth` schema with
//! a bcrypt user, RLS, an extension we do not allow) and a fake Vercel API
//! on 127.0.0.1, imported into a preview, verified, held for approval, then
//! cut over into production. Secrets must not appear in responses, the
//! audit log, webhook bodies or the log output.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/moved.rs"]
mod moved;

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use common::authenticator::{Passkey, Says, encode};
use common::router::{pg_database, pg_role};
use common::stack::{HOST, Stack, api_host};
use http::{Method, Request, StatusCode};
use oxarium_backend::crypto::Aad;
use oxarium_backend::enduser::factors::{self, Ask, Check, Owner};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::imports::report::{CutoverReport, Report};
use oxarium_backend::imports::sessions::{Brought, Limits};
use oxarium_backend::imports::{JobError, follow};
use oxarium_backend::password::PasswordService;
use oxarium_backend::totp;
use serde_json::{Value, json};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Connection, PgConnection};
use tower::ServiceExt;
use uuid::Uuid;

const VERCEL_TOKEN: &str = "vercel_tok.SECRET-0123456789";
const VERCEL_VALUE: &str = "vercel-secret-value-7f3a";
const SOURCE_PASSWORD: &str = "src-pw-Q9x7-unusual";
const OLD_PASSWORD: &str = "old supabase password";
const CALLBACK: &str = "https://app.example.test/auth/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// ------------------------------------------------------------------ log capture

/// The log lines written while `on`, of all tests of the process. Their
/// seeding statements, which hold the source password and the bcrypt hash,
/// are in no log ([`quiet`]).
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>, Arc<std::sync::atomic::AtomicBool>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Warnings and errors also go to the test output (shown on failure).
        let text = String::from_utf8_lossy(buf);
        if text.contains("\"level\":\"WARN\"") || text.contains("\"level\":\"ERROR\"") {
            eprint!("{text}");
        }
        if self.1.load(std::sync::atomic::Ordering::Acquire) {
            self.0.lock().unwrap().extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the process logs, at every level.
fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).ok();
        logs
    })
}

// ------------------------------------------------------------------ fake Vercel

#[derive(Clone, Default)]
struct Vercel {
    seen: Arc<Mutex<Vec<String>>>,
}

fn authorized(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {VERCEL_TOKEN}"))
}

async fn vercel_project(
    State(v): State<Vercel>,
    Path(project): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    v.seen.lock().unwrap().push(format!("project {project} {}", q.unwrap_or_default()));
    if !authorized(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": { "code": "forbidden", "token": VERCEL_TOKEN } })));
    }
    if project != "my-app" {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": { "code": "not_found" } })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "id": "prj_abc123", "name": "my-app", "framework": "nextjs", "buildCommand": "next build",
            "outputDirectory": ".next", "rootDirectory": null, "installCommand": null,
        })),
    )
}

async fn vercel_env(
    State(v): State<Vercel>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    v.seen.lock().unwrap().push(format!("env {id} {}", q.unwrap_or_default()));
    if !authorized(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let envs = json!([
        { "key": "API_KEY", "value": VERCEL_VALUE, "target": ["production", "preview"], "type": "encrypted" },
        { "key": "PREVIEW_ONLY", "value": "p", "target": ["preview"], "type": "plain" },
        { "key": "DEV_ONLY", "value": "d", "target": ["development"], "type": "plain" },
        { "key": "VERCEL_URL", "value": "x", "target": ["production"], "type": "system" },
        { "key": "bad-key", "value": "x", "target": ["production"], "type": "plain" },
        { "key": "SENSITIVE", "target": ["production"], "type": "sensitive" },
        { "key": "BRANCHY", "value": "b", "target": "preview", "gitBranch": "feature", "type": "plain" },
    ]);
    (StatusCode::OK, Json(json!({ "envs": envs })))
}

async fn vercel_domains(
    State(v): State<Vercel>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    v.seen.lock().unwrap().push(format!("domains {id} {}", q.unwrap_or_default()));
    if !authorized(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let domains = json!([
        { "name": "app.example.com" },
        { "name": "www.example.com", "redirect": "app.example.com" },
        { "name": "my-app.vercel.app" },
    ]);
    (StatusCode::OK, Json(json!({ "domains": domains, "pagination": { "next": null } })))
}

async fn start_vercel() -> (Vercel, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let v = Vercel::default();
    let app = Router::new()
        .route("/v9/projects/{project}", get(vercel_project))
        .route("/v10/projects/{id}/env", get(vercel_env))
        .route("/v9/projects/{id}/domains", get(vercel_domains))
        .with_state(v.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (v, host)
}

// ------------------------------------------------------------------ source database

struct Source {
    name: String,
    url: String,
    users: [Uuid; 6],
    hash: String,
}

fn pg_host_port() -> String {
    common::router::PgTarget::from_env().addr
}

/// A connection that writes no statement into the log.
async fn quiet(url: &str) -> PgConnection {
    url.parse::<PgConnectOptions>().unwrap().disable_statement_logging().connect().await.unwrap()
}

/// A small Supabase-shaped database, owned by a SCRAM login role.
async fn seed_source() -> Source {
    seed_source_with("").await
}

/// The same with `extra` run last (`{owner}` is the source's login role).
async fn seed_source_with(extra: &str) -> Source {
    let pg = common::router::PgTarget::from_env();
    let name = format!("oxsrc_{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut admin = quiet(&pg.admin_url).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET password_encryption = 'scram-sha-256'; CREATE ROLE {name} LOGIN PASSWORD '{SOURCE_PASSWORD}'; \
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; \
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let users = [(); 6].map(|()| Uuid::now_v7());
    // Supabase writes `$2a$`; the crate writes `$2b$` (same algorithm).
    let hash = bcrypt::hash(OLD_PASSWORD, 4).unwrap().replacen("$2b$", "$2a$", 1);
    let mut db = quiet(&pg.url_for(&name)).await;
    let [u1, u2, u3, u4, u5, u6] = users;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"
        CREATE SCHEMA auth; CREATE SCHEMA extensions;
        CREATE EXTENSION pgcrypto SCHEMA extensions;
        CREATE EXTENSION "uuid-ossp" SCHEMA extensions;
        CREATE TABLE auth.users (id uuid PRIMARY KEY, email text, encrypted_password text,
            email_confirmed_at timestamptz, confirmation_sent_at timestamptz, invited_at timestamptz,
            created_at timestamptz DEFAULT now(),
            raw_user_meta_data jsonb DEFAULT '{{}}', banned_until timestamptz, deleted_at timestamptz,
            is_anonymous boolean DEFAULT false);
        CREATE TABLE auth.identities (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid REFERENCES auth.users,
            provider text NOT NULL, identity_data jsonb);
        CREATE TYPE auth.factor_status AS ENUM ('unverified', 'verified');
        CREATE TABLE auth.mfa_factors (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid REFERENCES auth.users,
            factor_type text NOT NULL, status auth.factor_status NOT NULL, secret text);
        CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$;
        INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at, confirmation_sent_at,
                                raw_user_meta_data) VALUES
          ('{u1}', 'Ada@Example.com', '{hash}', now(), now() - interval '1 minute', '{{"full_name": "Ada Lovelace"}}'),
          ('{u2}', 'grace@example.com', '', now(), NULL, '{{}}'),
          ('{u3}', 'linus@example.com', NULL, NULL, NULL, '{{}}'),
          ('{u4}', NULL, NULL, NULL, NULL, '{{}}'),
          ('{u5}', 'old@example.com', '{hash}', now(), NULL, '{{}}'),
          ('{u6}', 'rosa@example.com', '{hash}', now(), now() - interval '1 minute', '{{}}');
        -- u1: a mail before the date; u2: Google verified the same address; u5: a date and nothing else;
        -- u6: proven, with a second step (u1 only began to set one up).
        INSERT INTO auth.identities (user_id, provider, identity_data) VALUES
          ('{u1}', 'email', '{{"sub": "{u1}"}}'),
          ('{u2}', 'google', '{{"sub": "google-sub-42", "email": "Grace@example.com", "email_verified": true}}'),
          ('{u3}', 'github', '{{"sub": "77"}}'),
          ('{u5}', 'google', '{{"sub": "google-sub-55"}}'),
          ('{u6}', 'google', '{{"sub": "google-sub-66", "email": "rosa@example.com", "email_verified": true}}');
        INSERT INTO auth.mfa_factors (user_id, factor_type, status, secret) VALUES
          ('{u1}', 'totp', 'unverified', 'JBSWY3DPEHPK3PXP'), ('{u6}', 'totp', 'verified', 'JBSWY3DPEHPK3PXP');

        CREATE TYPE public.mood AS ENUM ('happy', 'sad');
        CREATE TABLE public.profiles (id uuid PRIMARY KEY REFERENCES auth.users (id), name text NOT NULL,
            mood public.mood DEFAULT 'happy', token text DEFAULT encode(extensions.gen_random_bytes(8), 'hex'),
            created_at timestamptz DEFAULT now());
        CREATE TABLE public.notes (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            profile_id uuid NOT NULL REFERENCES public.profiles (id), body text NOT NULL,
            words int GENERATED ALWAYS AS (array_length(regexp_split_to_array(body, ' '), 1)) STORED, tag text,
            mark uuid DEFAULT extensions.uuid_generate_v4());
        CREATE SEQUENCE public.tickets START 100;
        CREATE INDEX notes_profile_idx ON public.notes (profile_id);
        ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
        CREATE POLICY own_profile ON public.profiles FOR SELECT TO authenticated USING (id = auth.uid());
        GRANT SELECT ON public.profiles TO authenticated;
        CREATE FUNCTION public.note_count(p uuid) RETURNS bigint LANGUAGE sql STABLE
            AS $$ SELECT count(*) FROM public.notes WHERE profile_id = p $$;
        CREATE VIEW public.profile_stats AS SELECT p.id, p.name, public.note_count(p.id) AS notes FROM public.profiles p;
        CREATE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql
            AS $$ BEGIN NEW.tag := coalesce(NEW.tag, 'none'); RETURN NEW; END $$;
        CREATE TRIGGER notes_touch BEFORE INSERT ON public.notes FOR EACH ROW EXECUTE FUNCTION public.touch();
        CREATE FUNCTION public.absolute(n int) RETURNS int LANGUAGE internal STRICT AS 'int4abs';
        INSERT INTO public.profiles (id, name) VALUES ('{u1}', 'Ada'), ('{u2}', 'Grace'), ('{u3}', 'Linus');
        INSERT INTO public.notes (profile_id, body) VALUES ('{u1}', 'first note'), ('{u1}', 'second one here'),
            ('{u2}', E'tab\tand\nnewline \\ backslash');
        SELECT setval('public.tickets', 140);
        ALTER TABLE public.profiles OWNER TO {name}; ALTER TABLE public.notes OWNER TO {name};
        ALTER VIEW public.profile_stats OWNER TO {name}; ALTER SEQUENCE public.tickets OWNER TO {name};
        GRANT USAGE ON SCHEMA auth, extensions TO {name};
        GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {name};
        {extra}
        "#,
        extra = extra.replace("{owner}", &name)
    )))
    .execute(&mut db)
    .await
    .unwrap();
    db.close().await.ok();
    let url = format!("postgresql://{name}:{SOURCE_PASSWORD}@{}/{name}?sslmode=disable", pg_host_port());
    Source { name, url, users, hash }
}

async fn drop_source(source: &Source) {
    let pg = common::router::PgTarget::from_env();
    let mut admin = PgConnection::connect(&pg.admin_url).await.unwrap();
    for sql in [
        format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", source.name),
        format!("DROP ROLE IF EXISTS {}", source.name),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.ok();
    }
    admin.close().await.ok();
}

// ------------------------------------------------------------------ the instance

struct World {
    stack: Stack,
    project: Uuid,
    prod: Uuid,
    provisioned: Mutex<HashSet<String>>,
    vercel: Vercel,
    client_id: String,
}

impl World {
    async fn start() -> Self {
        logs();
        let (vercel, vercel_host) = start_vercel().await;
        let stack = Stack::start_with(|env| {
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), format!("{},{vercel_host}", pg_host_port()));
            env.insert("VERCEL_API_URL".to_owned(), format!("http://{vercel_host}"));
            env.insert("MAIL_CAPTURE".to_owned(), "on".to_owned());
        })
        .await;
        let ws = stack.owner.workspace_id;
        let r = stack
            .app
            .put(
                &format!("/v1/workspaces/{ws}/auth"),
                &stack.owner.auth,
                json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } }),
            )
            .await;
        r.assert(StatusCode::OK, "");
        let (project, prod) = stack.app.create_project(&stack.owner.auth, ws, "shop").await;
        let r = stack
            .app
            .patch(&format!("/v1/projects/{project}/auth"), &stack.owner.auth, json!({ "redirect_uris": [CALLBACK] }))
            .await;
        r.assert(StatusCode::OK, "");
        let client_id = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
        stack.hook(prod, "https://hooks.example.test/oxarium").await;
        let provisioned = Mutex::new(HashSet::from([stack.db_ref.clone()]));
        Self { stack, project, prod, provisioned, vercel, client_id }
    }

    /// The fake fleet moves once: the node runs what it was given ([`World::run_node`]), then the
    /// router learns the routes.
    async fn converge(&self) {
        self.run_node().await;
        self.stack.sync_routes().await;
    }

    /// The node "runs" every database it was given (new ones are created in
    /// the test Postgres, with pgcrypto installed where the agent has it from
    /// the spec) and reports the specs it saw; the router knows nothing of it yet.
    async fn run_node(&self) {
        self.stack.pass().await;
        let desired = self.stack.db_node.desired(0, 0).await.body;
        let mut reports = Vec::new();
        for inst in desired["instances"].as_array().unwrap() {
            let mut report = json!({
                "id": inst["id"], "generation": inst["generation"], "state": "running", "restarts": 0,
                "healthy": true, "started_at": "2026-01-01T00:00:00Z", "address": "127.0.0.1",
            });
            if inst["kind"] == "postgres" {
                let db_ref = inst["spec"]["ref"].as_str().unwrap().to_owned();
                let fresh = self.provisioned.lock().unwrap().insert(db_ref.clone());
                if fresh {
                    self.stack.router.provision(&inst["spec"]).await;
                    let mut db = self.target(&db_ref).await;
                    let made = "CREATE SCHEMA IF NOT EXISTS extensions; GRANT USAGE ON SCHEMA extensions TO PUBLIC; \
                                CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA extensions; \
                                DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = \"$user\", public, extensions', \
                                current_database()); END $$";
                    sqlx::raw_sql(made).execute(&mut db).await.unwrap();
                    db.close().await.ok();
                }
                report["postgres"] = json!({ "size_bytes": 8_000_000, "connections": 1 });
            }
            reports.push(report);
        }
        self.stack
            .db_node
            .report(desired["generation"].as_i64().unwrap(), Value::Array(reports), json!([]))
            .await
            .assert(200, "");
        self.stack.pass().await;
    }

    async fn target(&self, db_ref: &str) -> PgConnection {
        PgConnection::connect(&self.stack.router.pg.url_for(&pg_database(db_ref))).await.unwrap()
    }

    async fn db_ref_of(&self, environment: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT ref FROM databases WHERE environment_id = $1 AND status <> 'deleting'")
            .bind(environment)
            .fetch_optional(&self.stack.app.db)
            .await
            .unwrap()
    }

    async fn import(&self, id: Uuid) -> Value {
        let r = self.stack.app.get(&format!("/v1/imports/{id}"), &self.stack.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    }

    async fn run(&self) -> usize {
        oxarium_backend::imports::run_pending(&self.stack.app.state).await
    }

    // ---------------------------------------------------------- end-user sign-in

    async fn send(
        &self,
        cookies: &mut Vec<(String, String)>,
        req: http::request::Builder,
        body: Body,
    ) -> (StatusCode, String, String) {
        let mut req = req.header("host", HOST);
        if !cookies.is_empty() {
            let cookie: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header("cookie", cookie.join("; "));
        }
        let mut req = req.body(body).unwrap();
        req.extensions_mut().insert(PeerAddr("203.0.113.7:4000".parse().unwrap()));
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let location = response.headers().get("location").map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default();
        for value in response.headers().get_all("set-cookie") {
            let pair = value.to_str().unwrap().split(';').next().unwrap();
            let (k, v) = pair.split_once('=').unwrap();
            cookies.retain(|(name, _)| name != k);
            if !v.is_empty() {
                cookies.push((k.to_owned(), v.to_owned()));
            }
        }
        let mut headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let status = common::follow_app_refresh(status, &mut headers, &text);
        let location = headers.get("location").map(|v| v.to_str().unwrap().to_owned()).unwrap_or(location);
        (status, location, text)
    }

    /// Password sign-in on the hosted page: the status of the form post.
    async fn password_signin(&self, email: &str, password: &str) -> StatusCode {
        let mut cookies = Vec::new();
        let authorize = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email&state=s&nonce=n\
             &code_challenge={CHALLENGE}&code_challenge_method=S256",
            self.client_id,
            url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>()
        );
        let (status, location, text) = self.send(&mut cookies, Request::builder().uri(authorize), Body::empty()).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{text}");
        let (status, _, page) = self.send(&mut cookies, Request::builder().uri(location), Body::empty()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let field = |name: &str| {
            let marker = format!("name=\"{name}\" value=\"");
            let start = page.find(&marker).unwrap() + marker.len();
            page[start..start + page[start..].find('"').unwrap()].replace("&amp;", "&")
        };
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("csrf", field("csrf")), ("flow", field("flow"))])
            .extend_pairs([("email", email), ("password", password)])
            .finish();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/signin/password")
            .header("content-type", "application/x-www-form-urlencoded");
        self.send(&mut cookies, req, Body::from(form)).await.0
    }

    async fn ws_scalar(&self, sql: &str) -> i64 {
        self.stack.scalar(sql).await
    }

    /// One request to the project's API with `key`, as an app sends it.
    async fn api(&self, method: Method, path: &str, key: &str, body: Value) -> (StatusCode, Value) {
        self.api_as(key, method, path, key, body).await
    }

    /// [`Self::api`] of whom the token `bearer` stands for.
    async fn api_as(&self, bearer: &str, method: Method, path: &str, key: &str, body: Value) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", api_host(&self.client_id))
            .header("apikey", key)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-supabase-api-version", "2024-01-01")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(PeerAddr("203.0.113.8:4000".parse().unwrap()));
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// A password sign-in at the project's API: the user, or the error's code.
    async fn api_signin(&self, email: &str, password: &str) -> Result<Value, String> {
        let body = json!({ "email": email, "password": password });
        let path = "/auth/v1/token?grant_type=password";
        let (status, body) = self.api(Method::POST, path, &self.client_id, body).await;
        if status == StatusCode::OK { Ok(body["user"].clone()) } else { Err(body["code"].to_string()) }
    }

    /// A sign-in at the project's API with a mailed code: the user.
    async fn api_code(&self, email: &str) -> Value {
        self.api_session(email).await["user"].clone()
    }

    /// The whole answer of [`Self::api_code`].
    async fn api_session(&self, email: &str) -> Value {
        let (status, body) = self.api(Method::POST, "/auth/v1/otp", &self.client_id, json!({ "email": email })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mails = self.stack.app.state.mailer.captured();
        let mail = mails.iter().rev().find(|mail| mail.to == email).expect("a mail");
        let is_code = |line: &&str| line.len() == 6 && line.bytes().all(|b| b.is_ascii_digit());
        let code = mail.text.lines().map(str::trim).find(is_code).expect("a code");
        let verify = json!({ "email": email, "token": code, "type": "email" });
        let (status, body) = self.api(Method::POST, "/auth/v1/verify", &self.client_id, verify).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The users' step of a cutover alone, as the job of the import `id` runs it.
    async fn import_users(&self, id: Uuid, source: &Source) -> Value {
        let state = &self.stack.app.state;
        let row = oxarium_backend::repo::imports::get(&state.db, id).await.unwrap().unwrap();
        let from = oxarium_backend::imports::source::Source::parse(&source.url, None).unwrap();
        let mut src = oxarium_backend::imports::source::connect(state, &from).await.unwrap();
        oxarium_backend::imports::accounts::import(state, &row, &mut src, &|| Ok(())).await.unwrap()
    }

    /// The sessions' step alone.
    async fn sessions_step(&self, id: Uuid, source: &Source, limits: Limits) -> Result<Brought, JobError> {
        let state = &self.stack.app.state;
        let row = oxarium_backend::repo::imports::get(&state.db, id).await.unwrap().unwrap();
        let from = oxarium_backend::imports::source::Source::parse(&source.url, None).unwrap();
        oxarium_backend::imports::sessions::import(state, &row, &from, limits, &|| Ok(())).await
    }

    /// What it says that it did.
    async fn import_sessions(&self, id: Uuid, source: &Source, limits: Limits) -> Value {
        self.sessions_step(id, source, limits).await.unwrap().report
    }

    /// The next look at the sources of the imports that are through, now: how many there were.
    async fn look(&self) -> usize {
        self.exec("UPDATE import_follows SET due_at = now()").await;
        follow::run_due(&self.stack.app.state).await
    }

    /// One that finds newer tokens only: its round is through.
    async fn look_for_tokens(&self) -> usize {
        self.exec("UPDATE import_follows SET round_after = 'ffffffff-ffff-ffff-ffff-ffffffffffff'").await;
        self.look().await
    }

    /// Ends the import `id` as a cutover does that is through: its source is looked at for tokens after `after`.
    async fn through(&self, id: Uuid, after: i64) {
        let state = &self.stack.app.state;
        self.exec(&format!("UPDATE imports SET state = 'cutting_over' WHERE id = '{id}'")).await;
        let row = oxarium_backend::repo::imports::get(&state.db, id).await.unwrap().unwrap();
        let cut = CutoverReport { sessions: Some(json!({})), follow_after: Some(after), ..Default::default() };
        let report = Report { cutover: Some(cut), ..Default::default() };
        oxarium_backend::service::imports::cutover_done(state, &row, report).await.unwrap();
    }

    /// What the import's report says of the looks.
    async fn looks(&self, id: Uuid) -> Value {
        self.import(id).await["report"]["cutover"]["sessions"]["looks"].clone()
    }

    /// A refresh at the project's API: the session, or the error's code.
    async fn api_refresh(&self, token: &str) -> Result<Value, String> {
        let path = "/auth/v1/token?grant_type=refresh_token";
        let (status, body) = self.api(Method::POST, path, &self.client_id, json!({ "refresh_token": token })).await;
        if status == StatusCode::OK { Ok(body) } else { Err(body["code"].as_str().unwrap_or("none").to_owned()) }
    }

    /// Somebody presses "That was not me" on the page behind the newest mail to `email`.
    async fn not_me(&self, email: &str) {
        let mails = self.stack.app.state.mailer.captured();
        let text = &mails.iter().rev().find(|mail| mail.to == email).expect("a mail").text;
        let link = text.split_whitespace().find_map(|word| word.split_once("/auth/v1/not-me?"));
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/v1/not-me")
            .header("host", api_host(&self.client_id))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(link.expect("a button").1.to_owned()))
            .unwrap();
        req.extensions_mut().insert(PeerAddr("203.0.113.8:4000".parse().unwrap()));
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        assert_eq!(router.oneshot(req).await.unwrap().status(), StatusCode::OK, "{text}");
    }

    /// The account that the user `id` of the source became, with its holder's rows.
    async fn account(&self, id: Uuid) -> Value {
        let sql = format!(
            "SELECT coalesce((SELECT to_jsonb(c) - ARRAY['user_id', 'project_id', 'scopes'] || jsonb_build_object( \
                       'holder_address', u.email, \
                       'password', (SELECT p.set_by FROM auth_private.project_passwords p WHERE p.user_id = u.id), \
                       'logins', (SELECT coalesce(jsonb_agg(i.provider || ' ' || i.subject ORDER BY i.provider), '[]') \
                                    FROM auth.identities i WHERE i.user_id = u.id AND i.project_id = c.project_id)) \
                      FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
                     WHERE c.project_id = '{}' AND c.subject = '{id}'), 'null'::jsonb)::text",
            self.project
        );
        serde_json::from_str(&self.stack.text(sql).await).unwrap()
    }
}

/// How many accounts of the import there are.
const IMPORTED: &str = "SELECT count(*) FROM auth.consents WHERE made_by = 'import'";

fn request(source: &Source, request_cutover: bool) -> Value {
    json!({
        "supabase": { "database_url": source.url },
        "vercel": { "token": VERCEL_TOKEN, "project": "my-app", "team_id": "team_42" },
        "request_cutover": request_cutover,
    })
}

fn entry<'a>(list: &'a Value, key: &str, value: &str) -> &'a Value {
    list.as_array().unwrap().iter().find(|e| e[key] == value).unwrap_or_else(|| panic!("no {key}={value} in {list}"))
}

#[tokio::test]
async fn supabase_and_vercel_into_a_preview_then_production_after_approval() {
    let w = World::start().await;
    let source = seed_source().await;
    logs().1.store(true, std::sync::atomic::Ordering::Release);
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let path = format!("/v1/projects/{}/imports", w.project);

    // ---- validation, address rule, Vercel refusing
    let r = app.post(&path, owner, json!({})).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app
        .post(
            &path,
            owner,
            json!({ "vercel": { "token": "short", "project": "my app" }, "supabase": { "database_url": "mysql://x" } }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    for field in ["vercel.token", "vercel.project", "supabase.database_url"] {
        assert!(r.text.contains(field), "{field}: {}", r.text);
    }
    let r = app
        .post(
            &path,
            owner,
            json!({ "supabase": { "database_url": format!("postgresql://u:{SOURCE_PASSWORD}@10.0.0.7/db") } }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("blocked_address"), "{}", r.text);
    assert!(!r.text.contains(SOURCE_PASSWORD));
    let r = app.post(&path, owner, json!({ "vercel": { "token": "wrong-token-123456", "project": "my-app" } })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["state"], "failed", "{}", r.text);
    assert_eq!(r.body["error"]["code"], "vercel_unauthorized");
    assert_eq!(r.body["preview_environment_id"], Value::Null);
    assert!(!r.text.contains(VERCEL_TOKEN) && !r.text.contains("wrong-token-123456"));

    // ---- the import (agent mode)
    let r = app.post(&path, owner, request(&source, true)).await;
    r.assert(StatusCode::CREATED, "");
    assert!(!r.text.contains(SOURCE_PASSWORD) && !r.text.contains(VERCEL_TOKEN) && !r.text.contains(VERCEL_VALUE));
    assert_eq!(r.body["state"], "queued");
    let id = r.id_at("/id");
    let preview = r.id_at("/preview_environment_id");
    assert!(r.body["report"]["vercel"].is_object(), "{}", r.text);
    app.post(&path, owner, request(&source, false)).await.assert(StatusCode::CONFLICT, "import_in_progress");
    let seen = w.vercel.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|s| s.starts_with("env prj_abc123 ") && s.contains("decrypt=true") && s.contains("teamId=team_42")),
        "{seen:?}"
    );
    let envs = app.get(&format!("/v1/projects/{}/environments", w.project), owner).await;
    let preview_env = entry(&envs.body["data"], "id", &preview.to_string());
    assert!(preview_env["name"].as_str().unwrap().starts_with("import-"), "{preview_env}");

    // The preview database comes up; the job restores into it.
    w.converge().await;
    let preview_ref = w.db_ref_of(preview).await.expect("the preview has a database");
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "awaiting_approval", "{imp:#}");
    assert_eq!(imp["error"], Value::Null);
    let report = &imp["report"];
    let db = &report["database"];
    assert_eq!(db["restored"], true);
    assert_eq!(entry(&db["tables"], "name", "profiles")["rows_written"], 3, "{db:#}");
    assert_eq!(entry(&db["tables"], "name", "notes")["rows_read"], 3);
    assert_eq!(entry(&db["tables"], "name", "notes")["rows_written"], 3);
    assert_eq!(entry(&db["extensions"], "name", "pgcrypto")["status"], "installed");
    // Postgres trusts the owner of a database with it.
    assert_eq!(entry(&db["extensions"], "name", "uuid-ossp")["status"], "installed");
    assert_eq!(entry(&db["extensions"], "name", "plpgsql")["status"], "builtin");
    // The project's Data API is off: the rules are listed and do not come, and the report begins with what that closes.
    let rls = &db["rls"];
    assert_eq!((&rls["carried"], &rls["exposed"]), (&json!(false), &json!(["public"])));
    assert_eq!(rls["lost"], json!({ "tables": 1, "functions": 2, "server": 0 }), "{rls:#}");
    let profiles = entry(&rls["closed"], "name", "profiles");
    assert_eq!((&profiles["reason"], &profiles["authenticated"]), (&json!("api_off"), &json!(["select"])));
    let functions: Vec<&Value> = rls["functions"].as_array().unwrap().iter().map(|f| &f["name"]).collect();
    assert_eq!(functions, ["absolute", "note_count"], "{rls:#}");
    let first = &report["verification"]["checks"][0];
    assert_eq!((&first["name"], &first["status"]), (&json!("rls"), &json!("warning")));
    let said = "1 table and 2 functions that visitors reached at the source are closed here. The project's Data API is off, \
                so 1 policy and row level security did not come: switch it on, then import again";
    assert_eq!(first["detail"], said);
    assert_eq!(db["rls"]["tables"], json!(["public.profiles"]));
    let policy = entry(&db["rls"]["policies"], "name", "own_profile");
    assert_eq!((policy["table"].as_str(), policy["command"].as_str()), (Some("profiles"), Some("SELECT")));
    assert_eq!(policy["roles"], json!(["authenticated"]));
    assert!(policy["using"].as_str().unwrap().contains("auth.uid()"), "{policy}");
    let role = entry(&db["roles"], "source", "authenticated");
    assert_eq!((&role["grants"], &role["mapped_to"]), (&json!(1), &json!("app")));
    assert_eq!(db["unmet"], json!([]));
    let skipped = db["skipped"].to_string();
    assert!(skipped.contains("profiles_id_fkey") && skipped.contains("auth"), "{skipped}");
    assert!(skipped.contains("language internal"), "{skipped}");
    assert!(db["failed"].as_array().unwrap().is_empty(), "{:#}", db["failed"]);
    let auth = &report["auth"];
    assert_eq!(auth["users"], 6, "{auth:#}");
    assert_eq!(auth["importable"], 6, "also who has no address");
    assert_eq!(auth["with_password"], 2, "ada's and old's; rosa's stays behind with her second step: {auth:#}");
    assert_eq!((&auth["with_second_step"], &auth["second_step_left"]), (&json!(1), &json!(1)), "{auth:#}");
    assert_eq!(auth["unsupported_hash"], 0);
    assert_eq!(auth["unconfirmed"], 1, "linus: {auth:#}");
    assert_eq!(auth["confirmed_without_proof"], 1, "old, with a date and no mail: {auth:#}");
    assert_eq!((&auth["skipped"], &auth["not_imported"]), (&json!({}), &json!(0)));
    assert_eq!(auth["unsupported_providers"], json!({}));
    assert_eq!((&auth["providers"]["google"], &auth["logins"]), (&json!(3), &json!({ "google": 2 })));
    let google = "https://kopi.auth.example.test/signin/google/callback";
    assert_eq!(auth["providers_to_set_up"], json!([{ "provider": "google", "callback": google }]));
    let told = entry(&report["verification"]["checks"], "name", "users");
    assert_eq!(told["status"], "warning");
    assert!(told["detail"].as_str().unwrap().contains("1 have a second step"), "{told}");
    let vercel = &report["vercel"];
    assert_eq!(entry(&vercel["variables"], "key", "API_KEY")["status"], json!(["preview", "staged"]), "{vercel:#}");
    assert_eq!(entry(&vercel["variables"], "key", "PREVIEW_ONLY")["status"], json!(["preview"]));
    assert_eq!(entry(&vercel["variables"], "key", "DEV_ONLY")["status"], json!(["development_only"]));
    assert_eq!(entry(&vercel["variables"], "key", "VERCEL_URL")["status"], json!(["platform"]));
    assert_eq!(entry(&vercel["variables"], "key", "bad-key")["status"], json!(["invalid_key"]));
    assert_eq!(entry(&vercel["variables"], "key", "SENSITIVE")["status"], json!(["unreadable"]));
    assert_eq!(entry(&vercel["variables"], "key", "BRANCHY")["status"], json!(["branch_specific"]));
    assert_eq!(entry(&vercel["domains"], "name", "app.example.com")["status"], "staged");
    assert_eq!(entry(&vercel["domains"], "name", "my-app.vercel.app")["status"], "platform");
    assert_eq!(vercel["service"]["status"], "created");
    assert_eq!(vercel["service"]["config"]["builder"], "nextjs");
    assert_eq!(report["verification"]["passed"], true, "{:#}", report["verification"]);
    let approval = imp["approval_id"].as_str().expect("agent mode asked for the cutover").to_owned();

    // The preview has the data, owned by `migration`, RLS off.
    let mut pv = w.target(&preview_ref).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.notes").fetch_one(&mut pv).await.unwrap();
    assert_eq!(rows, 3);
    let (owner_role, rls): (String, bool) = sqlx::query_as(
        "SELECT pg_get_userbyid(relowner)::text, relrowsecurity FROM pg_class WHERE oid = 'public.profiles'::regclass",
    )
    .fetch_one(&mut pv)
    .await
    .unwrap();
    assert_eq!((owner_role, rls), (pg_role(&preview_ref, "migration"), false));
    let body: String = sqlx::query_scalar("SELECT body FROM public.notes WHERE tag = 'none' ORDER BY id DESC LIMIT 1")
        .fetch_one(&mut pv)
        .await
        .unwrap();
    assert_eq!(body, "tab\tand\nnewline \\ backslash");
    let stats: i64 = sqlx::query_scalar("SELECT notes FROM public.profile_stats WHERE name = 'Ada'")
        .fetch_one(&mut pv)
        .await
        .unwrap();
    assert_eq!(stats, 2);
    // Identity and sequences continue after the source's values; triggers fire.
    let next: i64 = sqlx::query_scalar(
        "INSERT INTO public.notes (profile_id, body) SELECT id, 'new' FROM public.profiles LIMIT 1 RETURNING id",
    )
    .fetch_one(&mut pv)
    .await
    .unwrap();
    assert_eq!(next, 4);
    let marks = "SELECT count(DISTINCT mark) FROM public.notes";
    let marks: i64 = sqlx::query_scalar(marks).fetch_one(&mut pv).await.unwrap();
    assert_eq!(marks, 4, "of `uuid-ossp`");
    let ticket: i64 = sqlx::query_scalar("SELECT nextval('public.tickets')").fetch_one(&mut pv).await.unwrap();
    assert_eq!(ticket, 141);
    let mood: String =
        sqlx::query_scalar("SELECT mood::text FROM public.profiles LIMIT 1").fetch_one(&mut pv).await.unwrap();
    assert_eq!(mood, "happy");
    pv.close().await.ok();
    let vars = app.get(&format!("/v1/environments/{preview}/variables"), owner).await;
    assert!(vars.text.contains("API_KEY") && vars.text.contains("PREVIEW_ONLY"), "{}", vars.text);
    assert!(!vars.text.contains(VERCEL_VALUE));

    // ---- production untouched until the cutover
    let untouched = async |w: &World| {
        assert_eq!(w.db_ref_of(w.prod).await, None, "production has no database");
        let vars = w.stack.app.get(&format!("/v1/environments/{}/variables", w.prod), &w.stack.owner.auth).await;
        assert!(!vars.text.contains("API_KEY"), "{}", vars.text);
        let domains: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE environment_id = $1")
            .bind(w.prod)
            .fetch_one(&w.stack.app.db)
            .await
            .unwrap();
        assert_eq!(domains, 0);
        assert_eq!(w.ws_scalar(IMPORTED).await, 0);
    };
    untouched(&w).await;
    assert!(w.api_signin("ada@example.com", OLD_PASSWORD).await.is_err(), "no such user yet");

    // Cutover refused without an approval: asking again while one is
    // pending is refused, rejecting puts the import back to ready, and
    // nothing runs without an approval.
    app.post_empty(&format!("/v1/imports/{id}/cutover"), owner).await.assert(StatusCode::CONFLICT, "import_not_ready");
    let r = app.post(&format!("/v1/approvals/{approval}/reject"), owner, json!({ "note": "not yet" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(w.import(id).await["state"], "ready");
    assert_eq!(w.run().await, 0);
    let (_, token) =
        app.create_token(owner, w.stack.owner.workspace_id, &["databases:write", "projects:read"], None).await;
    let held = app.post_empty(&format!("/v1/imports/{id}/cutover"), &token).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "migration.cutover");
    assert_eq!(held.body["resource"]["environment_id"], w.prod.to_string());
    let approval = held.id_at("/id");
    assert_eq!(w.import(id).await["state"], "awaiting_approval");
    // A token cannot approve; nothing ran.
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), &token).await.assert(StatusCode::FORBIDDEN, "");
    assert_eq!(w.run().await, 0);
    untouched(&w).await;

    // ---- approved: the cutover job writes production
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await.assert(StatusCode::OK, "");
    assert_eq!(w.import(id).await["state"], "cutover_queued");
    let state = app.state.clone();
    let job = tokio::spawn(async move { oxarium_backend::imports::run_pending(&state).await });
    // The production database is created by the job; the node runs it.
    for _ in 0..200 {
        if w.db_ref_of(w.prod).await.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    w.converge().await;
    assert_eq!(job.await.unwrap(), 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["database"]["rows"], 6, "{cut:#}");
    assert_eq!((&cut["users"]["inserted"], &cut["users"]["with_password"]), (&json!(6), &json!(2)), "{cut:#}");
    assert_eq!(cut["variables"]["written"], json!(["API_KEY"]));
    assert_eq!(cut["domains"]["added"], json!(["app.example.com", "www.example.com"]));
    let prod_ref = w.db_ref_of(w.prod).await.unwrap();
    let mut pd = w.target(&prod_ref).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.profiles").fetch_one(&mut pd).await.unwrap();
    assert_eq!(rows, 3);
    pd.close().await.ok();
    let redirect: Option<String> =
        sqlx::query_scalar("SELECT redirect_to FROM domains WHERE hostname = 'www.example.com'")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(redirect.as_deref(), Some("app.example.com"));
    let vars = app.get(&format!("/v1/environments/{}/variables", w.prod), owner).await;
    assert!(vars.text.contains("API_KEY"), "{}", vars.text);
    // Users are accounts of the project: no person was made, and the source's word opens nothing else.
    let [ada, grace, linus, nameless, old, rosa] = source.users;
    let persons = "SELECT count(*) FROM auth.users WHERE email IS NOT NULL OR email_verified";
    let theirs = "SELECT (SELECT count(*) FROM auth_private.passwords) \
                       + (SELECT count(*) FROM auth.identities WHERE project_id IS NULL)";
    assert_eq!((w.ws_scalar(persons).await, w.ws_scalar(theirs).await), (0, 0));
    let came = |account: &Value| {
        let proven = (account["email_confirmed_at"].is_string(), account["confirmed_by"].clone());
        (account["email"].clone(), proven, account["password"].clone(), account["logins"].clone())
    };
    let proven = (true, json!("source"));
    let (yes, none) = (json!("import"), Value::Null);
    let accounts = [
        (ada, "ada@example.com", proven.clone(), yes.clone(), json!([])),
        (grace, "grace@example.com", proven.clone(), none.clone(), json!(["google google-sub-42"])),
        (linus, "linus@example.com", (false, none.clone()), none.clone(), json!([])),
        // A date of confirmation alone proves nothing: everything comes, and nobody vouches for the address.
        (old, "old@example.com", (true, none.clone()), yes.clone(), json!(["google google-sub-55"])),
        // What a second step guarded at the source does not come: a mailed code lets rosa in.
        (rosa, "rosa@example.com", proven, none.clone(), json!([])),
    ];
    for (id, email, proven, password, logins) in accounts {
        assert_eq!(came(&w.account(id).await), (json!(email), proven, password, logins), "{email}");
    }
    assert_eq!(came(&w.account(nameless).await), (none.clone(), (false, none.clone()), none, json!([])));
    // The old bcrypt password signs in at the project's API and is upgraded to Argon2id. On the sign-in pages, which
    // open every project of the workspace, it does not.
    assert_eq!(w.password_signin("ada@example.com", OLD_PASSWORD).await, StatusCode::UNAUTHORIZED);
    assert!(w.api_signin("rosa@example.com", OLD_PASSWORD).await.is_err());
    assert!(w.api_signin("ada@example.com", "wrong password").await.is_err());
    let user = w.api_signin("ada@example.com", OLD_PASSWORD).await.unwrap();
    assert_eq!((&user["id"], &user["user_metadata"]["full_name"]), (&json!(ada), &json!("Ada Lovelace")));
    let upgraded = "SELECT count(*) FROM auth_private.project_passwords WHERE hash LIKE '$argon2id$%'";
    assert_eq!(w.ws_scalar(upgraded).await, 1);
    // Secrets erased once the import ended.
    let (sealed, staged): (bool, i64) = sqlx::query_as(
        "SELECT source_sealed IS NOT NULL, (SELECT count(*) FROM import_variables WHERE import_id = $1) FROM imports WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!((sealed, staged), (false, 0));

    // ---- audit, webhooks, logs: never a secret
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE action LIKE 'migration.%' ORDER BY occurred_at")
            .fetch_all(&app.db)
            .await
            .unwrap();
    for a in [
        "migration.import_started",
        "migration.preview_ready",
        "migration.cutover_requested",
        "migration.cutover_started",
        "migration.cutover_completed",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a}: {actions:?}");
    }
    let events: Vec<String> = sqlx::query_scalar("SELECT type FROM webhook_events WHERE type LIKE 'migration.%'")
        .fetch_all(&app.db)
        .await
        .unwrap();
    for e in ["migration.preview_ready", "migration.failed", "migration.cutover_completed"] {
        assert!(events.iter().any(|x| x == e), "{e}: {events:?}");
    }
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT row_to_json(a)::text FROM audit_events a").fetch_all(&app.db).await.unwrap();
    let hooks: Vec<String> = sqlx::query_scalar("SELECT body FROM webhook_events").fetch_all(&app.db).await.unwrap();
    let stored: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(i)::text FROM imports i UNION ALL SELECT row_to_json(a)::text FROM approvals a",
    )
    .fetch_all(&app.db)
    .await
    .unwrap();
    let log = String::from_utf8_lossy(&logs().0.lock().unwrap()).into_owned();
    assert!(log.contains("import"), "the log capture works");
    for (n, secret) in [SOURCE_PASSWORD, VERCEL_TOKEN, VERCEL_VALUE, source.hash.as_str()].into_iter().enumerate() {
        for (what, text) in
            [("audit", audit.join("\n")), ("webhooks", hooks.join("\n")), ("imports", stored.join("\n"))]
        {
            assert!(!text.contains(secret), "{what} holds secret {n}");
        }
        let leaks: Vec<String> = log
            .lines()
            .filter(|l| l.contains(secret))
            .map(|l| l.replace(secret, "<SECRET>").chars().take(400).collect())
            .collect();
        assert!(leaks.is_empty(), "the log holds secret {n}: {leaks:#?}");
    }

    drop_source(&source).await;
    for db_ref in [preview_ref, prod_ref] {
        w.stack.router.drop_database(&db_ref).await;
    }
    w.stack.teardown().await;
}

#[tokio::test]
async fn source_failures_cancel_and_permissions() {
    let w = World::start().await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let path = format!("/v1/projects/{}/imports", w.project);
    let ws = w.stack.owner.workspace_id;

    // A token without variables:write cannot start an import; a viewer
    // token can read.
    let (_, reader) = app.create_token(owner, ws, &["projects:read"], None).await;
    let (_, narrow) = app.create_token(owner, ws, &["databases:write"], None).await;
    let body = json!({ "supabase": { "database_url": format!("postgresql://nobody:{SOURCE_PASSWORD}@{}/postgres?sslmode=disable", pg_host_port()) } });
    app.post(&path, &narrow, body.clone()).await.assert(StatusCode::FORBIDDEN, "");
    app.post(&path, &reader, body.clone()).await.assert(StatusCode::FORBIDDEN, "");

    // The source refuses the login: the import fails with
    // source_auth_failed, its secret is erased, the preview stays.
    let r = app.post(&path, owner, body).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "failed", "{imp:#}");
    assert_eq!(imp["error"]["code"], "source_auth_failed");
    assert!(!imp.to_string().contains(SOURCE_PASSWORD));
    let sealed: bool = sqlx::query_scalar("SELECT source_sealed IS NOT NULL FROM imports WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(!sealed);
    let list = app.get(&path, &reader).await;
    list.assert(StatusCode::OK, "");
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1);

    // Cancel a queued import; a canceled one cannot be cut over.
    let r = app.post(&path, owner, json!({ "vercel": { "token": VERCEL_TOKEN, "project": "my-app" } })).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let r = app.post_empty(&format!("/v1/imports/{id}/cancel"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["state"], "canceled");
    app.post_empty(&format!("/v1/imports/{id}/cutover"), owner).await.assert(StatusCode::CONFLICT, "import_not_ready");
    assert_eq!(w.run().await, 0);
    let staged: i64 = sqlx::query_scalar("SELECT count(*) FROM import_variables WHERE import_id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(staged, 0);

    // Rate limit: 10 imports per workspace per hour (12 calls so far
    // counted 2; the rest fill it).
    let mut limited = false;
    for _ in 0..12 {
        let r =
            app.post(&path, owner, json!({ "vercel": { "token": "wrong-token-123456", "project": "my-app" } })).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
        r.assert(StatusCode::CREATED, "");
    }
    assert!(limited, "the import rate limit applies");

    let provisioned = w.provisioned.lock().unwrap().clone();
    for db_ref in provisioned {
        if db_ref != w.stack.db_ref {
            w.stack.router.drop_database(&db_ref).await;
        }
    }
    w.stack.teardown().await;
}

// ------------------------------------------------------------------ untested paths

impl World {
    async fn exec(&self, sql: &str) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&self.stack.app.db).await.unwrap();
    }

    async fn i64(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&self.stack.app.db).await.unwrap()
    }

    async fn text(&self, sql: &str) -> Option<String> {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&self.stack.app.db).await.unwrap()
    }

    /// The import as a worker that died mid-job leaves it: `state`, taken by
    /// `attempts` workers, its lease run out.
    async fn lapse(&self, id: Uuid, state: &str, attempts: i32) {
        self.exec(&format!(
            "UPDATE imports SET state = '{state}', attempts = {attempts}, lease_until = now() - interval '1 second' \
             WHERE id = '{id}'"
        ))
        .await;
    }

    async fn rows(&self, db_ref: &str, sql: &str) -> i64 {
        let mut db = self.target(db_ref).await;
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&mut db).await.unwrap();
        db.close().await.ok();
        n
    }

    /// Runs a cutover job; the node runs the production database it creates.
    async fn run_cutover(&self) -> usize {
        let state = self.stack.app.state.clone();
        let job = tokio::spawn(async move { oxarium_backend::imports::run_pending(&state).await });
        // The fake fleet moves only when the test moves it: one pass could come before the new
        // database's placement and leave the job waiting its full time. So it moves every 50 ms
        // until the job has finished, for 60 s at most.
        let started = std::time::Instant::now();
        while !job.is_finished() {
            assert!(started.elapsed() < std::time::Duration::from_secs(60), "the cutover did not finish in 60 s");
            if self.db_ref_of(self.prod).await.is_some() {
                self.converge().await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        job.await.unwrap()
    }

    async fn approve_cutover(&self, id: Uuid) -> Uuid {
        let held = self.stack.app.post_empty(&format!("/v1/imports/{id}/cutover"), &self.stack.owner.auth).await;
        held.assert(StatusCode::ACCEPTED, "");
        self.approve(id, &held).await
    }

    async fn approve(&self, id: Uuid, held: &common::Resp) -> Uuid {
        let app = &self.stack.app;
        let approval = held.id_at("/id");
        app.post_empty(&format!("/v1/approvals/{approval}/approve"), &self.stack.owner.auth)
            .await
            .assert(StatusCode::OK, "");
        assert_eq!(self.import(id).await["state"], "cutover_queued");
        approval
    }

    async fn cleanup(&self) {
        let provisioned = self.provisioned.lock().unwrap().clone();
        for db_ref in provisioned {
            if db_ref != self.stack.db_ref {
                self.stack.router.drop_database(&db_ref).await;
            }
        }
        self.stack.teardown().await;
    }
}

/// Two imports run at a time and one of each workspace: one that waits, for its source or for its database, keeps
/// nobody else's waiting, and the next one of its own workspace has its turn after it.
#[tokio::test]
async fn an_import_that_waits_keeps_no_other_workspace_waiting() {
    let w = World::start().await;
    let source = seed_source().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let r = app.post("/v1/workspaces", owner, json!({ "name": "Beta" })).await;
    r.assert(StatusCode::CREATED, "");
    let (blog, _) = app.create_project(owner, ws, "blog").await;
    let (site, _) = app.create_project(owner, r.id_at("/id"), "site").await;
    let start = async |project: Uuid, body: Value| {
        let r = app.post(&format!("/v1/projects/{project}/imports"), owner, body).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/id")
    };
    let url = format!("postgresql://nobody:{SOURCE_PASSWORD}@{}/postgres?sslmode=disable", pg_host_port());
    let refused = json!({ "supabase": { "database_url": url } });
    // Nothing moves the fake fleet: the database that this one restores into never gets ready.
    let waits = start(w.project, request(&source, false)).await;
    let behind = start(blog, refused.clone()).await;
    let beside = start(site, refused).await;

    let worker = tokio::spawn(oxarium_backend::imports::run(app.state.clone()));
    let state = async |id: Uuid| w.import(id).await["state"].as_str().unwrap().to_owned();
    let started = std::time::Instant::now();
    while state(beside).await != "failed" {
        assert!(started.elapsed() < std::time::Duration::from_secs(30), "it waits behind another workspace's");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!((state(waits).await, state(behind).await), ("importing".to_owned(), "queued".to_owned()));
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    app.post_empty(&format!("/v1/imports/{waits}/cancel"), owner).await.assert(StatusCode::OK, "");
    assert_eq!(w.run().await, 1);
    assert_eq!(state(behind).await, "failed");

    drop_source(&source).await;
    w.cleanup().await;
}

/// Browsers look for their session under the first part of the API host's name: a project takes the one that the app's
/// users know from the source, unless another project has it or an account's tokens name the present one.
#[tokio::test]
async fn a_project_takes_the_name_of_its_source_before_it_has_an_account() {
    let w = World::start().await;
    let source = seed_source().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let (bakery, _) = app.create_project(owner, ws, "bakery").await;
    let start = async |project: Uuid| {
        let body = json!({ "supabase": { "database_url": source.url } });
        let r = app.post(&format!("/v1/projects/{project}/imports"), owner, body).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/id")
    };
    let (shop, bakery) = (start(w.project).await, start(bakery).await);
    let take = async |import: Uuid, url: &str| {
        let row = oxarium_backend::repo::imports::get(&app.db, import).await.unwrap().unwrap();
        let from = oxarium_backend::imports::source::Source::parse(url, None).unwrap();
        oxarium_backend::imports::accounts::take_api_host(&app.state, &row, &from).await.unwrap()
    };
    let of = |name: &str| format!("postgresql://postgres.{name}:p@aws-0-eu-central-1.pooler.supabase.com/postgres");
    let name = "abcdefghijklmnopqrst";
    let host = take(shop, &of(name)).await.unwrap();
    let address = format!("https://{}", api_host(name));
    assert_eq!((host.state.as_str(), &host.url), ("set", &address));
    assert_eq!(take(bakery, &of(name)).await.unwrap().state, "taken");
    // The host that it had answers too, with tokens that name the new one.
    let session = w.api_session("new@example.com").await;
    assert_eq!(claims(&session)["iss"], format!("{address}/auth/v1"));
    // A cutover that runs again finds its own name, and from the first account on the project keeps it.
    assert_eq!(take(shop, &of(name)).await.unwrap().state, "set");
    assert_eq!(take(shop, &of("bbbbbbbbbbbbbbbbbbbb")).await.unwrap().state, "in_use");
    assert_eq!(take(shop, &source.url).await, None, "a source of nobody's name");

    drop_source(&source).await;
    w.cleanup().await;
}

fn vercel_only(request_cutover: bool) -> Value {
    json!({ "vercel": { "token": VERCEL_TOKEN, "project": "my-app" }, "request_cutover": request_cutover })
}

/// A worker that stops mid-job: another one takes the job over after the
/// lease, the first one can no longer write, a restore that committed
/// before the worker could record it is not run twice, and the job fails
/// with `interrupted` once three workers stopped.
#[tokio::test]
async fn a_lost_lease_is_taken_over_and_three_stops_are_interrupted() {
    let w = World::start().await;
    let source = seed_source().await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let path = format!("/v1/projects/{}/imports", w.project);
    let r = app.post(&path, owner, request(&source, true)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let preview = r.id_at("/preview_environment_id");
    w.converge().await;
    let preview_ref = w.db_ref_of(preview).await.unwrap();

    // Worker 1 claims the job and dies without running it.
    let first = oxarium_backend::repo::imports::claim(&app.db).await.unwrap().expect("a job to claim");
    assert_eq!((first.id, first.attempts, first.state.as_str()), (id, 1, "importing"));
    assert_eq!(w.run().await, 0, "the lease still holds");
    w.exec(&format!("UPDATE imports SET lease_until = now() - interval '1 second' WHERE id = '{id}'")).await;
    // Worker 2 takes it over and finishes it.
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "awaiting_approval", "{imp:#}");
    assert_eq!(w.i64(&format!("SELECT attempts::bigint FROM imports WHERE id = '{id}'")).await, 2);
    assert_eq!(w.rows(&preview_ref, "SELECT count(*) FROM public.notes").await, 3);
    // Worker 1 has lost the job: it can neither renew nor write.
    assert!(!oxarium_backend::repo::imports::renew(&app.db, id, 1).await.unwrap());
    assert!(!oxarium_backend::repo::imports::save_report(&app.db, id, 1, &json!({})).await.unwrap());

    // A worker that committed the restore and stopped before recording
    // it: the next one finds the tables and keeps them.
    let approval = imp["approval_id"].as_str().unwrap().to_owned();
    app.post(&format!("/v1/approvals/{approval}/reject"), owner, json!({ "note": "redo" }))
        .await
        .assert(StatusCode::OK, "");
    w.exec(&format!(
        "UPDATE imports SET report = jsonb_set(jsonb_set(report, '{{database,restored}}', 'false'), \
                                     '{{database,committing}}', 'true') - 'auth' - 'verification' \
         WHERE id = '{id}'"
    ))
    .await;
    w.lapse(id, "importing", 1).await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "awaiting_approval", "{imp:#}");
    let db = &imp["report"]["database"];
    assert_eq!(db["restored"], true);
    assert!(db.get("committing").is_none(), "{db:#}");
    assert!(db["failed"].as_array().unwrap().is_empty(), "nothing restored twice: {:#}", db["failed"]);
    assert_eq!(entry(&db["tables"], "name", "notes")["rows_written"], 3);
    assert_eq!(imp["report"]["auth"]["importable"], 6);
    assert_eq!(imp["report"]["verification"]["passed"], true);
    assert_eq!(w.rows(&preview_ref, "SELECT count(*) FROM public.notes").await, 3);
    assert_ne!(imp["approval_id"].as_str().unwrap(), approval, "a new approval was filed");

    // Three workers stopped: the fourth fails the import as interrupted.
    app.post_empty(&format!("/v1/imports/{id}/cancel"), owner).await.assert(StatusCode::OK, "");
    let r = app.post(&path, owner, vercel_only(false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    assert_eq!(w.i64(&format!("SELECT count(*) FROM import_variables WHERE import_id = '{id}'")).await, 1);
    w.lapse(id, "importing", 3).await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "failed", "{imp:#}");
    assert_eq!(imp["error"]["code"], "interrupted");
    assert_eq!(w.i64(&format!("SELECT count(*) FROM import_variables WHERE import_id = '{id}'")).await, 0);
    let hook = w
        .text(&format!(
            "SELECT body FROM webhook_events WHERE type = 'migration.failed' AND body LIKE '%{id}%' LIMIT 1"
        ))
        .await
        .unwrap();
    assert!(hook.contains("interrupted") && hook.contains("\"stage\":\"import\""), "{hook}");

    drop_source(&source).await;
    w.cleanup().await;
}

/// Imports not cut over within 7 days of `ready` expire in the minute
/// sweep (the clock is moved by rewriting `ready_at`): secrets erased, a
/// pending cutover approval ends with them; younger imports stay.
#[tokio::test]
async fn imports_expire_seven_days_after_ready() {
    let w = World::start().await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let ws = w.stack.owner.workspace_id;
    let (second, _) = app.create_project(owner, ws, "second").await;
    let (third, _) = app.create_project(owner, ws, "third").await;
    let mut ids = Vec::new();
    for (project, agent) in [(w.project, false), (second, true), (third, false)] {
        let r = app.post(&format!("/v1/projects/{project}/imports"), owner, vercel_only(agent)).await;
        r.assert(StatusCode::CREATED, "");
        ids.push(r.id_at("/id"));
    }
    assert_eq!(w.run().await, 3);
    let [old, held, young] = [ids[0], ids[1], ids[2]];
    assert_eq!(w.import(old).await["state"], "ready");
    let imp = w.import(held).await;
    assert_eq!(imp["state"], "awaiting_approval", "{imp:#}");
    let approval = imp["approval_id"].as_str().unwrap().to_owned();
    assert!(imp["expires_at"].is_string(), "{imp:#}");

    // Nothing is due yet.
    oxarium_backend::imports::maintenance(&app.state).await;
    for id in [old, held, young] {
        assert_ne!(w.import(id).await["state"], "expired");
    }
    w.exec(&format!(
        "UPDATE imports SET ready_at = now() - interval '7 days 1 minute' WHERE id IN ('{old}', '{held}'); \
         UPDATE imports SET ready_at = now() - interval '6 days 23 hours' WHERE id = '{young}'"
    ))
    .await;
    oxarium_backend::imports::maintenance(&app.state).await;
    for id in [old, held] {
        let imp = w.import(id).await;
        assert_eq!(imp["state"], "expired", "{imp:#}");
        assert!(imp["finished_at"].is_string());
        assert_eq!(w.i64(&format!("SELECT count(*) FROM import_variables WHERE import_id = '{id}'")).await, 0);
    }
    assert_eq!(w.import(young).await["state"], "ready");
    assert_eq!(w.i64(&format!("SELECT count(*) FROM import_variables WHERE import_id = '{young}'")).await, 1);
    let r = app.get(&format!("/v1/approvals/{approval}"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "expired", "{}", r.text);
    let r = app.post_empty(&format!("/v1/approvals/{approval}/approve"), owner).await;
    assert!(r.status.is_client_error(), "an expired import's approval cannot be approved: {}", r.text);
    assert_eq!(w.import(held).await["state"], "expired");
    assert_eq!(w.i64("SELECT count(*) FROM audit_events WHERE action = 'migration.expired'").await, 2);
    // The sweep is idempotent.
    oxarium_backend::imports::maintenance(&app.state).await;
    assert_eq!(w.i64("SELECT count(*) FROM audit_events WHERE action = 'migration.expired'").await, 2);

    w.cleanup().await;
}

/// Agent mode files no approval when the verification fails (a table the
/// import cannot create), nor when sign-in is off; the import stays
/// `ready` and says why.
#[tokio::test]
async fn agent_mode_asks_for_nothing_when_verification_fails() {
    let w = World::start().await;
    let source = seed_source_with(
        "CREATE DOMAIN public.positive AS int CHECK (VALUE > 0); \
         CREATE TABLE public.scores (id int PRIMARY KEY, points public.positive); \
         INSERT INTO public.scores VALUES (1, 5), (2, 7); ALTER TABLE public.scores OWNER TO {owner};",
    )
    .await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let path = format!("/v1/projects/{}/imports", w.project);
    let r = app.post(&path, owner, request(&source, true)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    assert_eq!(imp["approval_id"], Value::Null);
    assert_eq!(imp["error"], Value::Null);
    let verification = &imp["report"]["verification"];
    assert_eq!(verification["passed"], false, "{verification:#}");
    let rows = entry(&verification["checks"], "name", "rows");
    assert_eq!(rows["status"], "failed");
    assert!(rows["detail"].as_str().unwrap().contains("1 tables differ or failed"), "{rows}");
    assert_ne!(entry(&imp["report"]["database"]["tables"], "name", "scores")["status"], "imported");
    assert_eq!(w.i64("SELECT count(*) FROM approvals WHERE action = 'migration.cutover'").await, 0);
    let passed = w
        .text("SELECT (metadata->>'verification_passed') FROM audit_events WHERE action = 'migration.preview_ready'")
        .await;
    assert_eq!(passed.as_deref(), Some("false"));

    // The verification passes, but end-user sign-in is off: no approval,
    // and `error` says why.
    app.post_empty(&format!("/v1/imports/{id}/cancel"), owner).await.assert(StatusCode::OK, "");
    let mut src = PgConnection::connect(&common::router::PgTarget::from_env().url_for(&source.name)).await.unwrap();
    sqlx::raw_sql("DROP TABLE public.scores; DROP DOMAIN public.positive").execute(&mut src).await.unwrap();
    src.close().await.ok();
    w.exec(&format!("UPDATE workspace_auth SET enabled = false WHERE workspace_id = '{}'", w.stack.owner.workspace_id))
        .await;
    let r = app.post(&path, owner, request(&source, true)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    assert_eq!(imp["report"]["verification"]["passed"], true, "{:#}", imp["report"]["verification"]);
    assert_eq!(imp["approval_id"], Value::Null);
    assert_eq!(imp["error"]["code"], "auth_disabled", "{imp:#}");
    assert_eq!(w.i64("SELECT count(*) FROM approvals WHERE action = 'migration.cutover'").await, 0);

    drop_source(&source).await;
    w.cleanup().await;
}

/// A cutover that fails after the database and the users (a staged value
/// that no longer opens), then is interrupted, then is asked for again:
/// it continues at the variables, and nothing is written twice.
#[tokio::test]
async fn a_failed_cutover_resumes_where_it_stopped() {
    let w = World::start().await;
    // A source from before second steps: it has no table of them.
    let source = seed_source_with("DROP TABLE auth.mfa_factors;").await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    let auth = &imp["report"]["auth"];
    assert_eq!((&auth["with_password"], &auth["with_second_step"]), (&json!(3), &json!(0)), "{auth:#}");

    // The staged production value is damaged: the variables step fails.
    let original: Vec<u8> = sqlx::query_scalar("SELECT value_sealed FROM import_variables WHERE import_id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    let mut damaged = original.clone();
    *damaged.last_mut().unwrap() ^= 0xff;
    let set_blob = async |blob: &[u8]| {
        sqlx::query("UPDATE import_variables SET value_sealed = $2 WHERE import_id = $1")
            .bind(id)
            .bind(blob)
            .execute(&app.db)
            .await
            .unwrap();
    };
    set_blob(&damaged).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    assert_eq!(imp["error"]["code"], "internal");
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["database"]["rows"], 6, "{cut:#}");
    assert_eq!(cut["users"]["inserted"], 6, "{cut:#}");
    assert!(cut.get("variables").is_none() && cut.get("domains").is_none(), "{cut:#}");
    let prod_ref = w.db_ref_of(w.prod).await.unwrap();
    assert_eq!(w.rows(&prod_ref, "SELECT count(*) FROM public.profiles").await, 3);
    assert_eq!(w.ws_scalar(IMPORTED).await, 6);
    let hook = w.text("SELECT body FROM webhook_events WHERE type = 'migration.failed' LIMIT 1").await.unwrap();
    assert!(hook.contains("\"stage\":\"cutover\""), "{hook}");

    // Asked again, then three workers stop: interrupted, back to ready
    // with the finished steps kept. The report is as before the answer to
    // the commit: the database knows that it went through.
    let sql = "SELECT xmin::text::bigint FROM pg_class WHERE oid = 'public.profiles'::regclass";
    let transaction = w.rows(&prod_ref, sql).await;
    let unanswered = "jsonb_set(report, '{cutover,database,committing}', to_jsonb";
    w.exec(&format!("UPDATE imports SET report = {unanswered}('{transaction}'::text)) WHERE id = '{id}'")).await;
    w.approve_cutover(id).await;
    w.lapse(id, "cutting_over", 3).await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    assert_eq!(imp["error"]["code"], "interrupted");
    assert_eq!(imp["report"]["cutover"]["users"]["inserted"], 6);

    // An earlier attempt already put one domain on production.
    let service: Uuid = imp["report"]["vercel"]["service"]["id"].as_str().unwrap().parse().unwrap();
    oxarium_backend::repo::domains::insert(
        &app.db,
        &oxarium_backend::repo::domains::NewDomain {
            id: Uuid::now_v7(),
            workspace_id: w.stack.owner.workspace_id,
            project_id: w.project,
            environment_id: w.prod,
            service_id: service,
            hostname: "app.example.com",
            redirect_to: None,
            verification_token: "earlier-attempt-token",
        },
    )
    .await
    .unwrap();

    // Fixed and asked again: it continues at the variables.
    set_blob(&original).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    assert_eq!(imp["error"], Value::Null);
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["users"]["inserted"], 6, "the users step was not run again: {cut:#}");
    assert!(cut["database"]["rows"] == 6 && cut["database"].get("committing").is_none(), "{cut:#}");
    assert_eq!(cut["variables"]["written"], json!(["API_KEY"]));
    assert_eq!(cut["domains"]["added"], json!(["app.example.com", "www.example.com"]), "{cut:#}");
    assert_eq!(w.rows(&prod_ref, "SELECT count(*) FROM public.profiles").await, 3);
    assert_eq!(w.rows(&prod_ref, "SELECT count(*) FROM public.notes").await, 3);
    assert_eq!(w.ws_scalar(IMPORTED).await, 6);
    let domains = format!("SELECT count(*) FROM domains WHERE environment_id = '{}'", w.prod);
    assert_eq!(w.i64(&domains).await, 2);
    let vars = app.get(&format!("/v1/environments/{}/variables", w.prod), owner).await;
    assert!(vars.text.contains("API_KEY"), "{}", vars.text);
    assert_eq!(w.i64("SELECT count(*) FROM approvals WHERE action = 'migration.cutover'").await, 3);
    let (sealed, staged): (bool, i64) = sqlx::query_as(
        "SELECT source_sealed IS NOT NULL, (SELECT count(*) FROM import_variables WHERE import_id = $1) FROM imports WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!((sealed, staged), (false, 0));

    drop_source(&source).await;
    w.cleanup().await;
}

/// The source goes on between two runs of a cutover, and the second one writes what holds then: an account that nobody
/// used here comes anew, also where an address went to another user, and goes when its user is gone there. One that
/// somebody used or changed here, or that something hangs on, stays as it is.
#[tokio::test]
async fn a_second_run_writes_what_the_source_says_now() {
    let w = World::start().await;
    let source = seed_source_with("DROP TABLE auth.mfa_factors;").await;
    let [ada, grace, linus, nameless, old, rosa] = source.users;
    let app = &w.stack.app;
    let r =
        app.post(&format!("/v1/projects/{}/imports", w.project), &w.stack.owner.auth, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    // A staged value that does not open stops the cutover after the users; the same statement repairs it.
    let damage = format!(
        "UPDATE import_variables SET value_sealed = set_byte(value_sealed, octet_length(value_sealed) - 1, \
                                         get_byte(value_sealed, octet_length(value_sealed) - 1) # 255) \
          WHERE import_id = '{id}'"
    );
    w.exec(&damage).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["report"]["cutover"]["users"]["inserted"], 6, "{imp:#}");
    let holder = async |id: Uuid| {
        let sql = format!("SELECT user_id::text FROM auth.consents WHERE subject = '{id}'");
        w.stack.text(sql).await
    };
    let (first, stays) = (holder(ada).await, [holder(grace).await, holder(linus).await, holder(old).await]);

    // Here: old signs in, somebody gives grace a role, and linus has a line in his history.
    w.api_signin("old@example.com", OLD_PASSWORD).await.unwrap();
    let mut admin = w.stack.admin().await;
    let here = format!(
        "UPDATE auth.consents SET app_metadata = '{{\"role\": \"vip\"}}', updated_at = now() \
          WHERE subject = '{grace}'; \
         INSERT INTO auth_private.account_events (id, project_id, user_id, kind) \
         SELECT uuidv7(), project_id, user_id, 'unbanned' FROM auth.consents WHERE subject = '{linus}'"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(here)).execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    // There: ada takes a new password and another address, the nameless one takes hers, rosa leaves.
    let new_password = "a new password at the source";
    let hash = bcrypt::hash(new_password, 4).unwrap();
    let there = format!(
        "UPDATE auth.users SET encrypted_password = '{hash}'; \
         UPDATE auth.users SET email = 'ada.l@example.com' WHERE id = '{ada}'; \
         UPDATE auth.users SET email = 'ada@example.com', email_confirmed_at = now(), \
                               confirmation_sent_at = now() - interval '1 minute' WHERE id = '{nameless}'; \
         DELETE FROM auth.identities WHERE user_id = '{rosa}'; DELETE FROM auth.users WHERE id = '{rosa}'"
    );
    let mut src = PgConnection::connect(&common::router::PgTarget::from_env().url_for(&source.name)).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(there)).execute(&mut src).await.unwrap();
    src.close().await.ok();

    w.exec(&format!("UPDATE imports SET report = report #- '{{cutover,users}}' WHERE id = '{id}'")).await;
    w.exec(&damage).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let users = &imp["report"]["cutover"]["users"];
    assert_eq!((&users["inserted"], &users["existing"], &users["users"]), (&json!(2), &json!(3), &json!(5)), "{users}");
    assert_eq!(w.ws_scalar(IMPORTED).await, 5);
    assert_eq!(w.account(rosa).await, Value::Null, "she is gone at the source");
    assert_ne!(holder(ada).await, first, "written anew");
    assert_eq!([holder(grace).await, holder(linus).await, holder(old).await], stays);
    assert_eq!(w.account(grace).await["app_metadata"], json!({ "role": "vip" }));
    assert_eq!(w.ws_scalar(WITHOUT_ACCOUNT).await, 0);
    let signed_in = async |email: &str, password: &str| w.api_signin(email, password).await.map(|u| u["id"].clone());
    assert_eq!(signed_in("ada.l@example.com", new_password).await, Ok(json!(ada)));
    assert_eq!(signed_in("ada@example.com", new_password).await, Ok(json!(nameless)));
    assert_eq!(signed_in("old@example.com", OLD_PASSWORD).await, Ok(json!(old)), "used here: as it was");

    drop_source(&source).await;
    w.cleanup().await;
}

impl World {
    /// An import that waits for its cutover, and the production database that it goes to.
    async fn ready_import(&self, source: &Source) -> (Uuid, String) {
        let app = &self.stack.app;
        let owner = &self.stack.owner.auth;
        let create = format!("/v1/environments/{}/database", self.prod);
        app.post_empty(&create, owner).await.assert(StatusCode::CREATED, "");
        let ask = json!({ "supabase": { "database_url": source.url }, "request_cutover": false });
        let r = app.post(&format!("/v1/projects/{}/imports", self.project), owner, ask).await;
        r.assert(StatusCode::CREATED, "");
        let id = r.id_at("/id");
        self.converge().await;
        assert_eq!(self.run().await, 1);
        assert_eq!(self.import(id).await["state"], "ready");
        (id, self.db_ref_of(self.prod).await.unwrap())
    }

    /// A cutover that does not come through: the import with its error.
    async fn refused_cutover(&self, id: Uuid, code: &str) -> Value {
        assert_eq!(self.run_cutover().await, 1);
        let imp = self.import(id).await;
        assert_eq!((&imp["state"], &imp["error"]["code"]), (&json!("ready"), &json!(code)), "{imp:#}");
        imp
    }

    /// Lets a cutover go on until its users are written and its restore stands still in production ([`LATE_SQL`]): its
    /// job, and the connection that holds it.
    async fn held_cutover(&self, id: Uuid, prod_ref: &str) -> (tokio::task::JoinHandle<usize>, PgConnection) {
        self.in_database(prod_ref, LATE_SQL).await;
        let mut gate = self.target(prod_ref).await;
        sqlx::raw_sql("SELECT pg_advisory_lock(4711)").execute(&mut gate).await.unwrap();
        self.approve_cutover(id).await;
        let state = self.stack.app.state.clone();
        let job = tokio::spawn(async move { oxarium_backend::imports::run_pending(&state).await });
        let started = std::time::Instant::now();
        let waits = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                        AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
        while self.rows(prod_ref, waits).await == 0 {
            assert!(!job.is_finished() && started.elapsed().as_secs() < 60, "the restore did not begin");
            self.converge().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(self.ws_scalar(IMPORTED).await, 6, "the users come before the database");
        (job, gate)
    }

    /// Statements in one of the databases, as its superuser.
    async fn in_database(&self, db_ref: &str, sql: &str) {
        let mut db = self.target(db_ref).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&mut db).await.unwrap();
        db.close().await.ok();
    }
}

/// Production's own trigger, which ends a restore at its commit, and before that lets it wait at its first table for as
/// long as another session holds the lock.
const LATE_SQL: &str = "
    CREATE SCHEMA late;
    CREATE TABLE late.once (id int UNIQUE DEFERRABLE INITIALLY DEFERRED);
    CREATE FUNCTION late.twice() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER
        AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(4711); INSERT INTO late.once VALUES (1); END $$;
    CREATE EVENT TRIGGER late ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION late.twice()";

/// No row is there whose owner is not, and nobody without their rows: whatever refuses the restore does so before a user is
/// written, the users come before the database, and go again when it does not come. The next run begins from nothing.
#[tokio::test]
async fn a_cutover_writes_the_users_before_their_rows() {
    let w = World::start().await;
    let source = seed_source().await;
    let (id, prod_ref) = w.ready_import(&source).await;

    // Somebody's table in production: refused before a user is written.
    w.in_database(&prod_ref, "CREATE TABLE public.mine (id int)").await;
    let approval = w.approve_cutover(id).await;
    let detail = w.text(&format!("SELECT detail FROM approvals WHERE id = '{approval}'")).await.unwrap();
    assert!(detail.contains("import 6 users with 0 sessions, restore 2 tables (6 rows) into production"), "{detail}");
    w.refused_cutover(id, "target_not_empty").await;
    assert_eq!(w.ws_scalar(IMPORTED).await, 0, "nobody was written");

    // The restore's commit fails: no row is there, and the accounts that were are gone again.
    w.in_database(&prod_ref, "DROP TABLE public.mine").await;
    w.in_database(&prod_ref, LATE_SQL).await;
    w.approve_cutover(id).await;
    let imp = w.refused_cutover(id, "restore_failed").await;
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["taken_back"], json!({ "accounts": 6, "still_here": 0 }), "{cut:#}");
    assert!(["database", "users", "writing_users"].iter().all(|step| cut.get(step).is_none()), "{cut:#}");
    assert_eq!((w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await), (0, 0));
    let tables = "SELECT count(*) FROM pg_class WHERE relname IN ('profiles', 'notes')";
    assert_eq!(w.rows(&prod_ref, tables).await, 0);

    // A table that is there by then does not say that the restore went through.
    let theirs = "DROP EVENT TRIGGER late; DROP SCHEMA late CASCADE; CREATE TABLE public.mine (id int)";
    w.in_database(&prod_ref, theirs).await;
    w.approve_cutover(id).await;
    w.refused_cutover(id, "target_not_empty").await;
    w.in_database(&prod_ref, "DROP TABLE public.mine").await;

    // Somebody signs up at the source, and gets a row there. The next run brings both.
    let new = Uuid::now_v7();
    let sql = format!(
        "INSERT INTO auth.users (id, email) VALUES ('{new}', 'new@example.com'); \
         INSERT INTO public.profiles (id, name) VALUES ('{new}', 'New')"
    );
    at_source(&source, &sql).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let cut = &imp["report"]["cutover"];
    assert_eq!((&cut["users"]["users"], &cut["database"]["rows"]), (&json!(7), &json!(7)), "{cut:#}");
    assert!(cut["database"].get("committing").is_none() && cut.get("taken_back").is_none(), "{cut:#}");
    assert_ne!(w.account(new).await, Value::Null);

    drop_source(&source).await;
    w.cleanup().await;
}

/// A cutover whose workers stopped has written accounts and no row: the last one takes them back. Whoever signed in here
/// meanwhile keeps theirs.
#[tokio::test]
async fn a_cutover_that_runs_out_takes_its_accounts_back() {
    let w = World::start().await;
    let source = seed_source().await;
    let (id, prod_ref) = w.ready_import(&source).await;
    let (job, gate) = w.held_cutover(id, &prod_ref).await;
    job.abort();
    assert!(job.await.unwrap_err().is_cancelled());
    gate.close().await.ok();
    w.api_signin("old@example.com", OLD_PASSWORD).await.unwrap();

    w.lapse(id, "cutting_over", 3).await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!((&imp["state"], &imp["error"]["code"]), (&json!("ready"), &json!("interrupted")), "{imp:#}");
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["taken_back"], json!({ "accounts": 5, "still_here": 1 }), "{cut:#}");
    let left = async || (w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await);
    assert_eq!(left().await, (1, 0));

    // Nobody asks for it again, and it expires.
    w.exec(&format!("UPDATE imports SET ready_at = now() - interval '8 days' WHERE id = '{id}'")).await;
    oxarium_backend::imports::maintenance(&w.stack.app.state).await;
    assert_eq!(w.import(id).await["state"], "expired");
    assert_eq!(left().await, (1, 0));

    drop_source(&source).await;
    w.cleanup().await;
}

/// Nobody can give an import up whose accounts are still there: while the Workspace DB does not let them go, a failed
/// cutover stays what it is, and a worker tries again.
#[tokio::test]
async fn a_cutover_that_is_given_up_leaves_no_account() {
    let w = World::start().await;
    let source = seed_source().await;
    let (id, prod_ref) = w.ready_import(&source).await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let (job, gate) = w.held_cutover(id, &prod_ref).await;
    let mut admin = w.stack.admin().await;
    let stay = "CREATE FUNCTION auth.stay() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not now'; END $$; \
                CREATE TRIGGER stay BEFORE DELETE ON auth.users EXECUTE FUNCTION auth.stay()";
    sqlx::raw_sql(stay).execute(&mut admin).await.unwrap();
    gate.close().await.ok();
    assert_eq!(job.await.unwrap(), 1);
    assert_eq!(w.import(id).await["state"], "cutting_over", "its accounts are still there");
    assert_eq!(w.ws_scalar(IMPORTED).await, 6);
    let cancel = format!("/v1/imports/{id}/cancel");
    app.post_empty(&cancel, owner).await.assert(StatusCode::CONFLICT, "conflict");

    sqlx::raw_sql("DROP TRIGGER stay ON auth.users; DROP FUNCTION auth.stay()").execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    w.lapse(id, "cutting_over", 3).await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!((&imp["state"], &imp["error"]["code"]), (&json!("ready"), &json!("interrupted")), "{imp:#}");
    assert_eq!(imp["report"]["cutover"]["taken_back"], json!({ "accounts": 6, "still_here": 0 }), "{imp:#}");
    app.post_empty(&cancel, owner).await.assert(StatusCode::OK, "");
    assert_eq!(w.import(id).await["state"], "canceled");
    assert_eq!((w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await), (0, 0));

    drop_source(&source).await;
    w.cleanup().await;
}

impl World {
    /// The project's Data API as the console sets it, on servers whose agents know it.
    async fn data_api(&self, schemas: &[&str]) {
        let mut db = self.stack.app.owner_db.acquire().await.unwrap();
        // The simulated agents report an older version each time.
        let newer = "CREATE OR REPLACE FUNCTION public.newer_agents() RETURNS trigger LANGUAGE plpgsql \
                         AS $$ BEGIN NEW.agent_version := '0.5.0-sim'; RETURN NEW; END $$; \
                     CREATE OR REPLACE TRIGGER newer_agents BEFORE UPDATE ON nodes \
                         FOR EACH ROW EXECUTE FUNCTION public.newer_agents(); \
                     UPDATE nodes SET hostname = hostname";
        sqlx::raw_sql(newer).execute(&mut *db).await.unwrap();
        let row = oxarium_backend::repo::data_api::DataApiRow {
            enabled: true,
            enabled_at: Some(time::OffsetDateTime::now_utc()),
            schemas: schemas.iter().map(|s| (*s).to_owned()).collect(),
            ..oxarium_backend::repo::data_api::DataApiRow::defaults(self.project)
        };
        oxarium_backend::repo::data_api::put(&mut db, &row).await.unwrap();
    }
}

/// What a project of Supabase has besides its tables: everything granted, a row in `profiles` for each new account, and
/// a function that reads the accounts.
const VISITORS_SQL: &str = r#"
    GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
    GRANT ALL ON public.profiles, public.notes, public.profile_stats TO anon, authenticated, service_role;
    ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
    CREATE POLICY own_notes ON public.notes TO authenticated USING (profile_id = auth.uid());
    CREATE FUNCTION public.handle_new_user() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
        AS $$ BEGIN INSERT INTO public.profiles (id, name) VALUES (NEW.id, 'New'); RETURN NEW; END $$;
    CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users
        FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
    CREATE FUNCTION public.my_address() RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = ''
        AS $$ SELECT email FROM auth.users WHERE id = auth.uid() $$;
    REVOKE EXECUTE ON FUNCTION public.my_address() FROM PUBLIC;
"#;

/// With the project's Data API on the rules for visitors come along. The cutover stands for the preview that somebody
/// read: another Data API refuses it before a user is written, and one right too many ends the restore.
#[tokio::test]
async fn the_rules_for_visitors_come_along_as_the_preview_showed_them() {
    let w = World::start().await;
    w.data_api(&["public"]).await;
    common::data_api::roles(&mut w.stack.admin().await).await;
    let source = seed_source_with(VISITORS_SQL).await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let ask = json!({ "supabase": { "database_url": source.url }, "request_cutover": false });
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, ask).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "ready", "{imp:#}");
    let db = &imp["report"]["database"];
    let rls = &db["rls"];
    assert_eq!(
        (&rls["carried"], &rls["lost"]),
        (&json!(true), &json!({ "tables": 1, "functions": 2, "server": 0 })),
        "{rls:#}"
    );
    assert_eq!(entry(&rls["closed"], "name", "profile_stats")["reason"], "not_security_invoker");
    assert_eq!(entry(&rls["functions"], "name", "absolute")["reason"], "not_restored");
    let counts = json!({ "total": 2, "created": 2, "failed": 0, "not_needed": 0 });
    assert_eq!(rls["policy_counts"], counts, "{rls:#}");
    assert_eq!(entry(&db["roles"], "source", "anon")["mapped_to"], "anon");
    assert_eq!(db["failed"], json!([]));
    let trigger = json!({ "kind": "auth_trigger", "name": "on_auth_user_created", "calls": "public.handle_new_user()",
                          "names": ["auth.users"] });
    let function = json!({ "kind": "function", "name": "public.my_address()", "names": ["auth.users"] });
    assert_eq!(db["unmet"], json!([trigger, function]));
    let first = &imp["report"]["verification"]["checks"][0];
    let said = "1 table and 2 functions that visitors reached at the source are closed here; 2 of 2 policies";
    assert_eq!((&first["name"], &first["detail"]), (&json!("rls"), &json!(said)));
    // Nobody has set one at this source, so a request may take as long as it likes there.
    let anon = json!({ "kind": "role", "name": "anon", "source_ms": null, "here_ms": 3000 });
    assert_eq!(db["time_limits"][0], anon, "{:#}", db["time_limits"]);
    let limits = entry(&imp["report"]["verification"]["checks"], "name", "time_limits");
    let said = "a request may take longer at the source: anon no limit (here 3 s), authenticated no limit (here 8 s), \
                service_role no limit (here 8 s)";
    assert_eq!((&limits["status"], &limits["detail"]), (&json!("warning"), &json!(said)));

    // Another Data API than that of the preview: nobody can be asked, and whoever said yes did not say it to this.
    let cutover = format!("/v1/imports/{id}/cutover");
    w.data_api(&["public", "api"]).await;
    app.post_empty(&cutover, owner).await.assert(StatusCode::CONFLICT, "data_api_changed");
    w.data_api(&["public"]).await;
    let approval = w.approve_cutover(id).await;
    let detail = w.text(&format!("SELECT detail FROM approvals WHERE id = '{approval}'")).await.unwrap();
    let said = "import 6 users with 0 sessions, restore 2 tables (6 rows) into production (closed here, reached by \
                visitors at the source: 1 table, 2 functions; 2 of 2 policies)";
    assert!(detail.contains(said), "{detail}");
    w.data_api(&["public", "api"]).await;
    w.refused_cutover(id, "data_api_changed").await;
    assert_eq!(w.ws_scalar(IMPORTED).await, 0, "nobody was written");
    w.data_api(&["public"]).await;

    // One right too many ends the restore.
    w.converge().await;
    let prod_ref = w.db_ref_of(w.prod).await.unwrap();
    let role = pg_role(&prod_ref, "migration");
    let too_many = format!("ALTER DEFAULT PRIVILEGES FOR ROLE {role} GRANT EXECUTE ON FUNCTIONS TO anon");
    w.in_database(&prod_ref, &too_many).await;
    w.approve_cutover(id).await;
    let imp = w.refused_cutover(id, "restore_failed").await;
    assert!(imp["error"]["message"].as_str().unwrap().contains("anon may call public.my_address()"), "{imp:#}");
    let cut = &imp["report"]["cutover"];
    assert_eq!(cut["taken_back"], json!({ "accounts": 6, "still_here": 0 }), "{cut:#}");
    assert_eq!((w.ws_scalar(IMPORTED).await, cut.get("users"), cut.get("database")), (0, None, None), "{cut:#}");
    let tables = "SELECT count(*) FROM pg_class WHERE relname IN ('profiles', 'notes')";
    assert_eq!(w.rows(&prod_ref, tables).await, 0);

    // Somebody signs up at the source, and gets a row there. The next run brings both.
    let new = Uuid::now_v7();
    at_source(&source, &format!("INSERT INTO auth.users (id, email) VALUES ('{new}', 'new@example.com')")).await;
    let taken_back = too_many.replace("GRANT", "REVOKE").replace("TO anon", "FROM anon");
    w.in_database(&prod_ref, &taken_back).await;
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let cut = &imp["report"]["cutover"];
    assert_eq!((&cut["users"]["users"], &cut["database"]["rows"]), (&json!(7), &json!(7)), "{cut:#}");
    assert_eq!(cut["database"]["lost"], json!({ "tables": 1, "functions": 2, "server": 0 }));
    assert!(cut["database"].get("committing").is_none(), "{cut:#}");
    assert_ne!(w.account(new).await, Value::Null);

    // In production each sees what is theirs.
    let mut prod = w.target(&prod_ref).await;
    let [ada, ..] = source.users;
    for (who, id, seen) in [("authenticated", ada, 1_i64), ("authenticated", new, 1), ("anon", ada, 0)] {
        let mut tx = prod.begin().await.unwrap();
        let sql = format!("SET LOCAL ROLE {who}; SET LOCAL \"request.jwt.claims\" = '{{\"sub\": \"{id}\"}}'");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut *tx).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM public.profiles").fetch_one(&mut *tx).await.unwrap();
        assert_eq!(rows, seen, "{who} {id}");
        tx.rollback().await.unwrap();
    }
    prod.close().await.ok();
    drop_source(&source).await;
    w.cleanup().await;
}

/// Users of the workspace whom no account names.
const WITHOUT_ACCOUNT: &str =
    "SELECT count(*) FROM auth.users u WHERE NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id)";

/// Two runs at the same time (a worker that lost its lease does not know it yet) leave every user once, in batches too,
/// and nobody without an account. A run after them takes everything back and writes it again.
#[tokio::test]
async fn two_runs_at_once_leave_every_user_once() {
    let w = World::start().await;
    let source = seed_source_with(
        "INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at) \
         SELECT gen_random_uuid(), 'user' || n || '@example.com', repeat('x', 60), now() \
           FROM generate_series(1, 1200) n;",
    )
    .await;
    let r = w
        .stack
        .app
        .post(&format!("/v1/projects/{}/imports", w.project), &w.stack.owner.auth, request(&source, false))
        .await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let (one, other) = tokio::join!(w.import_users(id, &source), w.import_users(id, &source));
    for done in [one, other] {
        assert_eq!((&done["users"], &done["not_imported"]), (&json!(1206), &json!(0)), "{done}");
    }
    assert_eq!((w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await), (1206, 0));
    let again = w.import_users(id, &source).await;
    assert_eq!((&again["inserted"], &again["existing"]), (&json!(1206), &json!(0)), "{again}");
    assert_eq!((w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await), (1206, 0));

    // A cutover that is given up takes them all back, but for whoever is here already.
    let used = w.api_signin("old@example.com", OLD_PASSWORD).await.unwrap();
    let state = &w.stack.app.state;
    let row = oxarium_backend::repo::imports::get(&state.db, id).await.unwrap().unwrap();
    for gone in [1205, 0] {
        assert_eq!(oxarium_backend::imports::accounts::take_back(state, &row).await.unwrap(), gone);
        assert_eq!((w.ws_scalar(IMPORTED).await, w.ws_scalar(WITHOUT_ACCOUNT).await), (1, 0));
    }
    assert_eq!(w.api_signin("old@example.com", OLD_PASSWORD).await.unwrap()["id"], used["id"]);

    drop_source(&source).await;
    w.cleanup().await;
}

/// People of the workspace whose address the source has too: the account that comes waits for them. Their own password
/// does not open it. A mailed code does, and joins it: it keeps its id. What the source proved stays with it; without a
/// proof its password and its logins end then.
#[tokio::test]
async fn an_imported_account_waits_for_the_person_of_its_address() {
    let w = World::start().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let own_password = "their own password here";
    let (blog, _) = app.create_project(owner, ws, "blog").await;
    let people = [w.stack.account(blog, "ada@example.com").await, w.stack.account(blog, "old@example.com").await];
    let hash = app.state.passwords.hash(own_password.to_owned()).await.unwrap();
    let mut admin = w.stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) SELECT unnest($1::uuid[]), $2")
        .bind(people.to_vec())
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let source = seed_source().await;
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    assert_eq!(w.import_users(id, &source).await["inserted"], 6, "a person of the workspace is no user of the project");

    let [ada, _, _, _, old, _] = source.users;
    for (user, email) in [(ada, "ada@example.com"), (old, "old@example.com")] {
        assert!(w.api_signin(email, own_password).await.is_err(), "{email}: the person's password");
        assert_eq!(w.api_signin(email, OLD_PASSWORD).await.unwrap()["id"], json!(user), "{email}");
        assert_eq!(w.account(user).await["holder_address"], Value::Null, "{email}: still apart");
        assert_eq!(w.api_code(email).await["id"], json!(user), "{email}");
        let joined = w.account(user).await;
        assert_eq!((&joined["holder_address"], &joined["logins"]), (&json!(email), &json!([])), "{joined:#}");
    }
    assert_eq!(w.api_signin("ada@example.com", OLD_PASSWORD).await.unwrap()["id"], json!(ada));
    assert!(w.api_signin("old@example.com", OLD_PASSWORD).await.is_err(), "whoever chose it proved nothing");
    // A later run leaves them alone.
    let again = w.import_users(id, &source).await;
    assert_eq!((&again["inserted"], &again["existing"]), (&json!(4), &json!(2)), "{again}");
    assert_eq!(w.account(ada).await["holder_address"], "ada@example.com");

    drop_source(&source).await;
    w.cleanup().await;
}

/// The users that [`KINDS_SQL`] adds to a source, by their address.
const KINDS: [&str; 18] = [
    "eve", "tom", "far", "nora", "anon", "big", "huge", "long", "pics", "sam", "sue", "taken", "gil", "kept", "ivy",
    "kim", "gone", "bad",
];

fn kind(name: &str) -> Uuid {
    let n = KINDS.iter().position(|kind| *kind == name).unwrap();
    format!("00000000-0000-4000-8000-{n:012}").parse().unwrap()
}

/// The table of passkeys of a source of today.
const PASSKEYS_SQL: &str = r#"
    CREATE TABLE auth.webauthn_credentials (id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL REFERENCES auth.users, credential_id bytea NOT NULL UNIQUE, public_key bytea NOT NULL,
        attestation_type text NOT NULL DEFAULT '', aaguid uuid, sign_count bigint NOT NULL DEFAULT 0,
        transports jsonb NOT NULL DEFAULT '[]', backup_eligible boolean NOT NULL DEFAULT false,
        backed_up boolean NOT NULL DEFAULT false, friendly_name text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
        last_used_at timestamptz);
    GRANT SELECT ON auth.webauthn_credentials TO {owner};
"#;

/// Everybody was made on 1 January 2025, confirmed their address by a mail and has the old password, but for what the
/// statements below say. The columns are those of a source of today.
const KINDS_SQL: &str = r#"
    ALTER TABLE auth.users ADD COLUMN phone text, ADD COLUMN phone_confirmed_at timestamptz,
        ADD COLUMN last_sign_in_at timestamptz, ADD COLUMN updated_at timestamptz, ADD COLUMN raw_app_meta_data jsonb,
        ADD COLUMN is_sso_user boolean NOT NULL DEFAULT false;
    ALTER TABLE auth.identities ADD COLUMN provider_id text, ADD COLUMN created_at timestamptz,
        ADD COLUMN last_sign_in_at timestamptz;
    INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at, confirmation_sent_at, created_at)
        SELECT k.id, k.name || '@example.com', o.encrypted_password, '2025-01-02 00:00+00', '2025-01-01 12:00+00',
               '2025-01-01 00:00+00'
          FROM kinds k CROSS JOIN (SELECT encrypted_password FROM auth.users WHERE email = 'old@example.com') o;
    CREATE FUNCTION pg_temp.k(text) RETURNS uuid LANGUAGE sql AS 'SELECT id FROM kinds WHERE name = $1';
    UPDATE auth.users SET last_sign_in_at = '2025-02-03 00:00+00', updated_at = '2025-02-04 00:00+00',
            banned_until = '2025-01-05', raw_user_meta_data = '{"plan": "pro"}',
            raw_app_meta_data = '{"provider": "github", "providers": ["github", "email"], "role": "editor"}'
      WHERE id = pg_temp.k('eve');
    INSERT INTO auth.webauthn_credentials (user_id, credential_id, public_key)
        SELECT pg_temp.k(n), n::bytea,
               decode('a5010203262001215820' || repeat('61', 32) || '225820' || repeat('62', 32), 'hex')
          FROM unnest(ARRAY['eve', 'sue']) n;
    INSERT INTO auth.identities (user_id, provider, provider_id, identity_data, created_at) VALUES
        (pg_temp.k('eve'), 'github', 'gh-1', '{"sub": "not this one"}', '2025-01-01 00:00+00'),
        (pg_temp.k('eve'), 'custom:acme', 'a-1', '{}', now()), (pg_temp.k('eve'), 'slack', 's-1', '{}', now()),
        (pg_temp.k('gil'), 'github', 'gh-9', '{}', now()),
        (pg_temp.k('kim'), 'keycloak', 'k-1', '{"email": "kim@example.com", "email_verified": true}', now()),
        (pg_temp.k('sue'), 'sso:0f1e', 'u-1', '{"email": "sue@example.com", "email_verified": true}', now());
    UPDATE auth.users SET banned_until = now() + interval '1 day' WHERE id = pg_temp.k('tom');
    UPDATE auth.users SET banned_until = '9999-12-31' WHERE id = pg_temp.k('far');
    UPDATE auth.users SET email = NULL, email_confirmed_at = NULL, phone = '4915112345678',
            phone_confirmed_at = '2025-01-02' WHERE id = pg_temp.k('nora');
    UPDATE auth.users SET email = NULL, email_confirmed_at = NULL, encrypted_password = NULL, is_anonymous = true
      WHERE id = pg_temp.k('anon');
    UPDATE auth.users SET raw_app_meta_data = jsonb_build_object('banned', true, 'x', repeat('x', 1500))
      WHERE id = pg_temp.k('big');
    UPDATE auth.users SET raw_app_meta_data = jsonb_build_object('x', repeat('x', 5000)) WHERE id = pg_temp.k('huge');
    UPDATE auth.users SET raw_user_meta_data = jsonb_build_object('x', repeat('x', 20000)) WHERE id = pg_temp.k('long');
    UPDATE auth.users SET raw_user_meta_data = jsonb_build_object('x', repeat('x', 300000))
      WHERE id = pg_temp.k('pics');
    UPDATE auth.users SET is_sso_user = true, email = 'Eve@example.com' WHERE id = pg_temp.k('sam');
    UPDATE auth.users SET is_sso_user = true WHERE id = pg_temp.k('sue');
    UPDATE auth.users SET email_confirmed_at = NULL, confirmation_sent_at = NULL, invited_at = created_at
      WHERE id = pg_temp.k('ivy');
    UPDATE auth.users SET confirmation_sent_at = NULL WHERE id = pg_temp.k('kim');
    UPDATE auth.users SET deleted_at = now() WHERE id = pg_temp.k('gone');
    UPDATE auth.users SET email = 'no address' WHERE id = pg_temp.k('bad');
    DROP TABLE kinds;
    GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {owner};
"#;

/// Every kind of user that a source can have: what comes with them, what stays behind and is said before the cutover,
/// and who does not come.
#[tokio::test]
async fn every_kind_of_user_comes_as_an_account_or_is_named_before() {
    let w = World::start().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    // The project has an account already, with an address and a login that the source has too, and it once banned
    // somebody who left.
    let there = w.stack.account(w.project, "taken@example.com").await;
    let key = oxarium_backend::enduser::flow::runtime_key(&app.state).await.unwrap();
    let kept = oxarium_backend::enduser::flow::Macs::new(key, ws).kept_ban(Some(w.project), "kept@example.com");
    let mut admin = w.stack.admin().await;
    let already = format!(
        "INSERT INTO auth.identities (user_id, provider, subject, project_id) \
         VALUES ('{there}', 'github', 'gh-9', '{project}'); \
         INSERT INTO auth_private.kept_bans (project_id, address_hash, banned_until) \
         VALUES ('{project}', decode('{kept}', 'hex'), now() + interval '1 day')",
        project = w.project
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(already)).execute(&mut admin).await.unwrap();
    admin.close().await.ok();
    let kinds: Vec<String> = KINDS.iter().map(|name| format!("('{}'::uuid, '{name}')", kind(name))).collect();
    let kinds = format!("CREATE TABLE kinds AS SELECT * FROM (VALUES {}) k(id, name);", kinds.join(", "));
    let source = seed_source_with(&format!("{kinds}{PASSKEYS_SQL}{KINDS_SQL}")).await;

    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, true)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    let (auth, verification) = (&imp["report"]["auth"], &imp["report"]["verification"]);
    let counts = json!({
        "users": 24, "importable": 20, "with_password": 13, "unsupported_hash": 0, "not_imported": 3, "existing": 0,
        "skipped": { "deleted": 1, "duplicate_email": 1, "invalid_email": 1 },
        "address_taken": 1, "taken_addresses": ["taken@example.com"], "login_taken": 1,
        "logins": { "github": 1, "google": 2 },
        "unsupported_providers": { "custom:acme": 1, "keycloak": 1, "slack": 1 },
        "unconfirmed": 2, "open_invitations": 1, "confirmed_without_proof": 2, "with_second_step": 1,
        "second_step_left": 1, "factors_left": 0, "with_passkey": 1, "passkeys_left": 1, "sso": 1,
        "anonymous": 1, "phones": 1, "only_phone": 1, "phone_left": 0,
        "user_metadata_long": 1, "user_metadata_left": 1,
        "app_metadata_left": 2, "closed_users": [kind("big"), kind("huge")],
    });
    for (name, count) in counts.as_object().unwrap() {
        assert_eq!(&auth[name], count, "{name}: {auth:#}");
    }
    let set_up: Vec<&Value> = auth["providers_to_set_up"].as_array().unwrap().iter().map(|p| &p["provider"]).collect();
    assert_eq!(set_up, ["github", "google"]);
    let sessions = entry(&verification["checks"], "name", "sessions");
    assert_eq!((&sessions["status"], &auth["sessions"]["unread"]), (&json!("warning"), &json!(true)), "{sessions}");
    assert!(sessions["detail"].as_str().unwrap().starts_with("everybody signs in again"), "{sessions}");
    let told = entry(&verification["checks"], "name", "users")["detail"].as_str().unwrap();
    for text in ["3 do not come", "Taken already: taken@example.com.", "custom:acme 1", "2 have a confirmed address"] {
        assert!(told.contains(text), "{text}: {told}");
    }
    // Who may not read the project's users does not read their addresses here.
    let (_, token) = app.create_token(owner, ws, &["projects:read"], None).await;
    let r = app.get(&format!("/v1/imports/{id}"), &token).await;
    r.assert(StatusCode::OK, "");
    assert!(!r.text.contains("taken@example.com") && r.body["report"]["auth"]["address_taken"] == 1, "{}", r.text);
    // Accounts that come closed: a person decides, nobody else.
    let closed = entry(&verification["checks"], "name", "app_metadata");
    assert!(closed["detail"].as_str().unwrap().contains(&kind("huge").to_string()), "{closed}");
    assert_eq!((&closed["status"], &verification["passed"]), (&json!("failed"), &json!(false)));
    assert_eq!((&imp["state"], &imp["approval_id"]), (&json!("ready"), &Value::Null));

    let held = app.post(&format!("/v1/imports/{id}/cutover"), owner, json!({ "sessions": false })).await;
    held.assert(StatusCode::ACCEPTED, "");
    let told = "import 20 users without their sessions (3 do not come, 2 come closed";
    assert!(held.text.contains(told), "{}", held.text);
    w.approve(id, &held).await;
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let none = json!({ "wanted": false, "users": 0, "written": 0, "left": {} });
    assert_eq!(imp["report"]["cutover"]["sessions"], none);
    let users = json!({
        "users": 20, "inserted": 20, "existing": 0, "with_password": 13, "not_imported": 3, "address_taken": 1,
        "login_taken": 1, "app_metadata_left": 2,
    });
    assert_eq!(imp["report"]["cutover"]["users"], users);
    let stored = w.text(&format!("SELECT row_to_json(i)::text FROM imports i WHERE id = '{id}'")).await.unwrap();
    assert!(!stored.contains("taken@example.com"), "the address went when the import ended");

    // With everything: the source's id and dates, the metadata without what is ours to say, the login by its id there.
    let eve = w.account(kind("eve")).await;
    for (name, value) in json!({
        "email": "eve@example.com", "confirmed_by": "source", "made_by": "import", "holder_address": null,
        "password": "import", "logins": ["github gh-1"], "banned_until": null, "is_anonymous": false,
        "user_metadata": { "plan": "pro" }, "app_metadata": { "role": "editor" },
    })
    .as_object()
    .unwrap()
    {
        assert_eq!(&eve[name], value, "{name}: {eve:#}");
    }
    let user = w.api_signin("eve@example.com", OLD_PASSWORD).await.unwrap();
    assert_eq!((&user["id"], &user["created_at"]), (&json!(kind("eve")), &json!("2025-01-01T00:00:00Z")));
    assert_eq!((&user["user_metadata"]["plan"], &user["app_metadata"]["role"]), (&json!("pro"), &json!("editor")));
    // A ban comes with its time, and one that the project kept for the address joins it.
    let banned = Err("\"user_banned\"".to_owned());
    for name in ["tom", "far", "kept", "big", "huge"] {
        assert_eq!(w.api_signin(&format!("{name}@example.com"), OLD_PASSWORD).await, banned, "{name}");
    }
    let until = async |name: &str| w.account(kind(name)).await["banned_until"].clone();
    assert_eq!((until("far").await, until("huge").await), (json!("infinity"), json!("infinity")));
    assert!(until("tom").await != json!("infinity") && until("kept").await != json!("infinity"));
    assert_eq!(w.ws_scalar("SELECT count(*) FROM auth_private.kept_bans").await, 0);
    // The way out for one that came closed.
    let r = app.post_empty(&format!("/v1/environments/{}/auth/secret-key/rotate", w.prod), owner).await;
    let secret = r.body["secret_key"].as_str().unwrap().to_owned();
    let path = |name: &str| format!("/auth/v1/admin/users/{}", kind(name));
    let open = json!({ "app_metadata": { "banned": false }, "ban_duration": "none" });
    let (status, body) = w.api(Method::PUT, &path("big"), &secret, open).await;
    assert_eq!(status, StatusCode::OK, "{body:#}");
    let user = w.api_signin("big@example.com", OLD_PASSWORD).await.unwrap();
    assert_eq!(user["app_metadata"]["banned"], json!(false));
    // Who has only a number, or nothing, owns their rows still.
    let (_, nora) = w.api(Method::GET, &path("nora"), &secret, Value::Null).await;
    assert_eq!((&nora["phone"], &nora["is_anonymous"]), (&json!("4915112345678"), &json!(false)), "{nora:#}");
    assert_eq!(nora.get("last_sign_in_at"), None, "she never came");
    assert_eq!(w.account(kind("anon")).await["is_anonymous"], true);
    // What was too long, or not ours to take.
    let long = w.account(kind("long")).await;
    assert_eq!(long["user_metadata"]["x"].as_str().unwrap().len(), 20_000);
    assert_eq!(w.account(kind("pics")).await["user_metadata"], json!({}));
    let gil = w.account(kind("gil")).await;
    assert_eq!((&gil["logins"], &gil["password"]), (&json!([]), &json!("import")));
    let kim = w.account(kind("kim")).await;
    assert_eq!((&kim["confirmed_by"], &kim["password"]), (&Value::Null, &json!("import")), "a provider nobody knows");
    for name in ["sue", "ivy"] {
        let bare = w.account(kind(name)).await;
        assert_eq!((&bare["logins"], &bare["password"]), (&json!([]), &Value::Null), "{name}: {bare:#}");
        assert_eq!((&bare["confirmed_by"], &bare["invited_at"]), (&Value::Null, &Value::Null), "{name}");
    }
    for name in ["sam", "taken", "gone", "bad"] {
        assert_eq!(w.account(kind(name)).await, Value::Null, "{name}");
    }
    let same = format!(
        "SELECT count(*) FROM auth.consents c JOIN auth.identities i USING (user_id, project_id) \
          WHERE c.user_id = '{there}' AND c.email = 'taken@example.com' AND i.subject = 'gh-9' AND c.made_by IS NULL"
    );
    assert_eq!(w.ws_scalar(&same).await, 1, "the project's own account is as it was");
    // A bare account that nobody opened within a week is no sign-up that ran out: rows name its id.
    let mut conn = oxarium_backend::enduser::connect(&app.state, ws).await.unwrap();
    oxarium_backend::enduser::store::purge_expired(&mut conn).await.unwrap();
    drop(conn);
    assert_ne!(w.account(kind("ivy")).await, Value::Null);

    drop_source(&source).await;
    w.cleanup().await;
}

/// The second steps of [`seed_source`]'s users, in the tables of a source of today. Of ada an authenticator, a set of
/// recovery codes and a phone; of linus, who never confirmed his address, an authenticator; of old one whose secret is
/// encrypted; of grace a phone. The import's role may not read who has a passkey, or who is signed in.
const STEPS_SQL: &str = r#"
    CREATE TYPE auth.factor_type AS ENUM ('totp', 'webauthn', 'phone', 'recovery_code');
    ALTER TABLE auth.mfa_factors ALTER COLUMN factor_type TYPE auth.factor_type USING factor_type::auth.factor_type,
        ADD COLUMN friendly_name text, ADD COLUMN created_at timestamptz NOT NULL DEFAULT '2025-03-01 00:00+00',
        ADD COLUMN updated_at timestamptz NOT NULL DEFAULT '2025-03-02 00:00+00', ADD COLUMN phone text,
        ADD COLUMN last_challenged_at timestamptz;
    CREATE TABLE auth.mfa_recovery_code_sets (id uuid PRIMARY KEY, user_id uuid NOT NULL UNIQUE REFERENCES auth.users,
        mfa_factor_id uuid NOT NULL UNIQUE REFERENCES auth.mfa_factors);
    CREATE TABLE auth.mfa_recovery_codes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), code_hash text NOT NULL,
        mfa_recovery_code_set_id uuid NOT NULL REFERENCES auth.mfa_recovery_code_sets, consumed_at timestamptz);
    GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {owner};
    CREATE TABLE auth.webauthn_credentials (user_id uuid REFERENCES auth.users);
    CREATE TABLE auth.sessions (id uuid, user_id uuid); CREATE TABLE auth.refresh_tokens (session_id uuid);
    INSERT INTO auth.mfa_factors (id, user_id, factor_type, friendly_name, status, secret, phone)
        SELECT f.id::uuid, u.id, f.kind::auth.factor_type, f.name, 'verified', f.secret, f.phone
          FROM (VALUES
            ('00000000-0000-4000-8000-0000000000a1', 'Ada@Example.com', 'totp', 'phone', '{secret}', NULL),
            ('00000000-0000-4000-8000-0000000000a2', 'Ada@Example.com', 'recovery_code', 'Recovery codes', NULL, NULL),
            ('00000000-0000-4000-8000-0000000000a3', 'Ada@Example.com', 'phone', NULL, NULL, '4915112345678'),
            ('00000000-0000-4000-8000-0000000000b1', 'linus@example.com', 'totp', NULL, '{secret}', NULL),
            ('00000000-0000-4000-8000-0000000000c1', 'old@example.com', 'totp', NULL, '{"key_id":"1"}', NULL),
            ('00000000-0000-4000-8000-0000000000d1', 'grace@example.com', 'phone', NULL, NULL, '4915112345679')
          ) f(id, email, kind, name, secret, phone) JOIN auth.users u USING (email);
    INSERT INTO auth.mfa_recovery_code_sets SELECT gen_random_uuid(), user_id, id FROM auth.mfa_factors
      WHERE factor_type = 'recovery_code';
    INSERT INTO auth.mfa_recovery_codes (code_hash, mfa_recovery_code_set_id, consumed_at)
        SELECT c.hash, s.id, c.used::timestamptz
          FROM auth.mfa_recovery_code_sets s CROSS JOIN (VALUES {codes}) c(hash, used);
"#;

/// An authenticator comes along with the password that it guarded and the recovery codes that are left, also when a run
/// comes twice and when the source is imported into a second project. Who has none that can come is bare.
#[tokio::test]
async fn second_steps_come_along_or_their_users_come_bare() {
    let w = World::start().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let secret = [9_u8; totp::SECRET_LEN];
    // The next one, which counts already: none from before the import does.
    let shown = || totp::generate(secret, totp::now_unix() + 30).unwrap();
    let passwords = PasswordService::with_params(1, 64, 1, 1).await.unwrap();
    let mut codes = Vec::new();
    for (code, used) in
        [("abcdefghijklmnop", "NULL"), ("bcdefghijklmnopq", "'2025-04-01'"), ("cdefghijklmnopqr", "NULL")]
    {
        codes.push(format!("('{}', {used})", passwords.hash(code.to_owned()).await.unwrap()));
    }
    let steps = STEPS_SQL.replace("{secret}", &totp::encode_secret(&secret)).replace("{codes}", &codes.join(", "));
    let source = seed_source_with(&steps).await;
    let [ada, grace, linus, _, old, rosa] = source.users;

    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    let auth = &imp["report"]["auth"];
    for (name, count) in [("with_second_step", 5), ("second_step_left", 3), ("factors_left", 1), ("with_password", 1)] {
        assert_eq!(auth[name], count, "{name}: {auth:#}");
    }
    let none = json!({ "users": 0, "importable": 0, "left": {}, "unread": true });
    assert_eq!(auth["sessions"], none);
    let told = entry(&imp["report"]["verification"]["checks"], "name", "users")["detail"].as_str().unwrap();
    for text in ["3 have a second step that cannot come", "1 second steps stay behind", "how many have passkeys"] {
        assert!(told.contains(text), "{text}: {told}");
    }
    let stored = w.text(&format!("SELECT row_to_json(i)::text FROM imports i WHERE id = '{id}'")).await.unwrap();
    assert!(!stored.contains(&totp::encode_secret(&secret)) && !stored.contains("argon2id"));

    // What nobody used is taken back with its second steps, and written anew.
    let rows = "SELECT (SELECT count(*) FROM auth_private.factors) * 100 \
                       + (SELECT count(*) FROM auth_private.recovery_codes)";
    for _ in 0..2 {
        let done = w.import_users(id, &source).await;
        assert_eq!((&done["inserted"], &done["existing"]), (&json!(6), &json!(0)), "{done}");
        assert_eq!(w.ws_scalar(rows).await, 302, "ada's two and linus's, and two codes");
    }
    let spent = "SELECT count(*) FROM auth_private.factors \
                  WHERE kind = 'totp' AND last_step BETWEEN extract(epoch FROM now()) / 30 - 4 AND \
                                                            extract(epoch FROM now()) / 30";
    assert_eq!(w.ws_scalar(spent).await, 2, "no code from before now passes");
    for id in [grace, old, rosa] {
        let bare = w.account(id).await;
        assert_eq!((&bare["password"], &bare["logins"]), (&Value::Null, &json!([])), "{bare:#}");
        assert_eq!(bare["factors"], Value::Null, "{bare:#}");
    }
    let guarded = w.account(linus).await;
    assert_eq!((&guarded["password"], &guarded["factors"][0]["factor_type"]), (&Value::Null, &json!("totp")));

    // Her password opens a session as at the source: the app asks for the second step.
    let sign_in = async || {
        let password = json!({ "email": "ada@example.com", "password": OLD_PASSWORD });
        let (status, body) = w.api(Method::POST, "/auth/v1/token?grant_type=password", &w.client_id, password).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(claims(&body)["aal"], "aal1");
        body
    };
    let call = async |session: &Value, method: Method, path: &str, body: Value| {
        let (token, path) = (session["access_token"].as_str().unwrap(), format!("/auth/v1/factors/{path}"));
        w.api_as(token, method, &path, &w.client_id, body).await
    };
    let session = sign_in().await;
    let factors = session["user"]["factors"].as_array().unwrap();
    let shows = |f: &Value| [&f["id"], &f["factor_type"], &f["friendly_name"], &f["status"]].map(Value::clone);
    assert_eq!(
        factors.iter().map(shows).collect::<Vec<_>>(),
        [
            ["00000000-0000-4000-8000-0000000000a1", "totp", "phone", "verified"].map(Value::from),
            ["00000000-0000-4000-8000-0000000000a2", "recovery_code", "Recovery codes", "verified"].map(Value::from),
        ]
    );
    let phone = factors[0]["id"].as_str().unwrap();
    let (status, challenge) = call(&session, Method::POST, &format!("{phone}/challenge"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let answer = json!({ "challenge_id": challenge["id"], "code": shown() });
    let (status, body) = call(&session, Method::POST, &format!("{phone}/verify"), answer).await;
    assert_eq!((status, &claims(&body)["aal"]), (StatusCode::OK, &json!("aal2")), "{body}");
    // Without the authenticator a recovery code passes, once, and none that was used at the source.
    let mut session = sign_in().await;
    for (code, passes) in [("bcdefghijklmnopq", false), ("ABCD-EFGH-IJKL-MNOP", true)] {
        let (status, body) = call(&session, Method::POST, "recovery-codes/verify", json!({ "code": code })).await;
        assert_eq!(status == StatusCode::OK, passes, "{code}: {body}");
        if passes {
            session = body;
        }
    }
    let (_, left) = call(&session, Method::GET, "recovery-codes", Value::Null).await;
    assert_eq!(left["remaining"], 1, "{left}");
    // Who never confirmed the address opens the account with a mailed code, and has the second step still.
    let user = w.api_code("linus@example.com").await;
    assert_eq!((&user["id"], &user["factors"][0]["status"]), (&json!(linus), &json!("verified")), "{user:#}");

    // Into another project: the ids are in use, and each secret opens as its own factor.
    let (blog, _) = app.create_project(owner, ws, "blog").await;
    let r = app.post(&format!("/v1/projects/{blog}/imports"), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(w.import_users(r.id_at("/id"), &source).await["inserted"], 6);
    let mut conn = oxarium_backend::enduser::connect(&app.state, ws).await.unwrap();
    let owner = Owner::Account { project: blog, id: ada };
    let ask = Ask { owner, session: None, preview: None, address: "192.0.2.1".parse().unwrap(), answers: None };
    let look = factors::look(&mut conn, &ask).await.unwrap().unwrap();
    let device = look.devices().next().unwrap();
    assert_ne!(device.id.to_string(), phone);
    let checked = look.check(&app.state.keyring, ws, device, &shown()).unwrap();
    assert!(matches!(checked, Check::Right(_)), "{checked:?}");
    conn.rollback().await.unwrap();
    drop(conn);

    drop_source(&source).await;
    w.cleanup().await;
}

/// A passkey that somebody added at the source opens the app here, once the project has passkeys on for the name that
/// it is bound to. The source's database does not say that name: the device does, and from then on it is no other.
#[tokio::test]
async fn a_passkey_of_the_source_opens_the_app_under_its_name() {
    let w = World::start().await;
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let source = seed_source_with(PASSKEYS_SQL).await;
    let [ada, _, linus, ..] = source.users;
    let says = Says::at("https://app.shop.test");
    let there = |user: Uuid| {
        let options = json!({
            "challenge": encode(b"asked there"),
            "rp": { "id": "shop.test" },
            "user": { "id": encode(user.to_string().as_bytes()) },
        });
        Passkey::create(&options, &says).0
    };
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let row = |id: u8, user: Uuid, passkey: &Passkey, key: &[u8]| {
        format!(
            "INSERT INTO auth.webauthn_credentials (id, user_id, credential_id, public_key, sign_count, transports, \
                                                    backup_eligible, friendly_name, created_at, last_used_at) \
             VALUES ('00000000-0000-4000-8000-0000000000{id:02}', '{user}', '\\x{}', '\\x{}', 7, \
                     '[\"internal\"]', true, 'Phone', '2026-04-01 00:00+00', '2026-04-02 00:00+00');",
            hex(&passkey.id),
            hex(key)
        )
    };
    // One that she uses, one with a key that nobody can read, and one of somebody who never confirmed his address.
    let (mut phone, broken, his) = (there(ada), there(ada), there(linus));
    phone.count = 7;
    let rows = [
        row(1, ada, &phone, &phone.public_key()),
        row(2, ada, &broken, b"no key"),
        row(3, linus, &his, &his.public_key()),
    ];
    at_source(&source, &rows.concat()).await;

    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    let auth = &imp["report"]["auth"];
    assert_eq!((&auth["with_passkey"], &auth["passkeys_left"]), (&json!(1), &json!(2)), "{auth:#}");
    let told = entry(&imp["report"]["verification"]["checks"], "name", "users")["detail"].as_str().unwrap();
    for text in ["1 come with passkeys", "for the name that they had at the source", "2 passkeys stay behind"] {
        assert!(told.contains(text), "{text}: {told}");
    }
    let kept = async || {
        let sql = "SELECT string_agg((to_jsonb(f) - ARRAY['user_id', 'project_id'])::text, ' ') \
                     FROM auth_private.factors f WHERE kind = 'passkey'";
        serde_json::from_str::<Value>(&w.stack.text(sql.to_owned()).await).unwrap()
    };
    // What nobody used is taken back, and written anew.
    for _ in 0..2 {
        assert_eq!(w.import_users(id, &source).await["inserted"], 6);
        let passkey = kept().await;
        for (name, value) in json!({
            "id": "00000000-0000-4000-8000-000000000001", "name": "Phone", "set_by": "import", "rp_id": null,
            "credential_id": format!("\\x{}", hex(&phone.id)), "sign_count": 7, "transports": ["internal"],
            "holder_checked": false, "created_at": "2026-04-01T00:00:00+00:00",
            "last_used_at": "2026-04-02T00:00:00+00:00",
        })
        .as_object()
        .unwrap()
        {
            assert_eq!(&passkey[name], value, "{name}: {passkey:#}");
        }
    }

    w.stack.on_the_web(w.project, &[("production", "app.shop.test", "active", None)]).await;
    // How many passkeys stop as the project takes this name for them.
    let bind = async |name: &str| {
        let settings = json!({ "api_auth": { "passkeys": { "enabled": true, "rp_id": name } } });
        let r = app.patch(&format!("/v1/projects/{}/auth", w.project), owner, settings).await;
        r.assert(StatusCode::OK, "");
        r.body["api_auth"]["passkeys"]["stopped"].clone()
    };
    let enter = async |phone: &mut Passkey, says: &Says| {
        let path = |half: &str| format!("/auth/v1/passkeys/authentication/{half}");
        let (status, asked) = w.api(Method::POST, &path("options"), &w.client_id, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{asked}");
        let credential = phone.sign(&asked["options"], says);
        let answer = json!({ "challenge_id": asked["challenge_id"], "credential": credential });
        w.api(Method::POST, &path("verify"), &w.client_id, answer).await
    };
    let refused = |(status, body): (StatusCode, Value), why: &str| {
        let code = json!("webauthn_verification_failed");
        assert_eq!((status, &body["code"]), (StatusCode::BAD_REQUEST, &code), "{why}: {body}");
    };
    // For another name it opens nothing, and it is still not known which one it is for.
    assert_eq!(bind("app.shop.test").await, Value::Null);
    refused(enter(&mut phone, &says).await, "for another name");
    assert_eq!(kept().await["rp_id"], Value::Null);
    assert_eq!(bind("shop.test").await, 0, "nobody knows of one that it was for the name before");
    for count in [9, 10] {
        let (status, session) = enter(&mut phone, &says).await;
        assert_eq!((status, &session["user"]["id"]), (StatusCode::OK, &json!(ada)), "{session}");
        // The device has looked at her. Whether it had when she added the passkey, the source does not say.
        assert_eq!(claims(&session)["aal"], "aal1");
        let passkey = kept().await;
        assert_eq!((&passkey["rp_id"], &passkey["sign_count"]), (&json!("shop.test"), &json!(count)));
    }
    // Now it has a name, and is counted and refused like any other.
    assert_eq!(bind("app.shop.test").await, 1);
    refused(enter(&mut phone, &says.clone().name("app.shop.test")).await, "it is for the name before");

    drop_source(&source).await;
    w.cleanup().await;
}

/// The claims of a sign-in's access token.
fn claims(session: &Value) -> Value {
    let payload = session["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
    serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(payload.as_bytes()).unwrap()).unwrap()
}

/// The tables in which a source of today keeps its sessions.
const SESSIONS_SQL: &str = r#"
    CREATE TYPE auth.aal_level AS ENUM ('aal1', 'aal2', 'aal3');
    CREATE TABLE auth.sessions (id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES auth.users,
        created_at timestamptz, updated_at timestamptz, factor_id uuid, aal auth.aal_level, not_after timestamptz,
        refreshed_at timestamp, user_agent text, ip inet, tag text, oauth_client_id uuid,
        refresh_token_hmac_key text, refresh_token_counter bigint, scopes text);
    CREATE TABLE auth.refresh_tokens (id bigserial PRIMARY KEY, token text UNIQUE, user_id text, revoked boolean,
        parent text, session_id uuid REFERENCES auth.sessions ON DELETE CASCADE);
    CREATE INDEX ON auth.refresh_tokens (session_id, revoked);
    GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {owner};
"#;

/// SQL: a session of `user` at the source, begun on 1 March 2025, as `set` says, with the random tokens `tokens`, of
/// which each one replaced the one before it.
fn session_there(id: Uuid, user: Uuid, set: &str, tokens: &[&str]) -> String {
    let mut sql = format!(
        "INSERT INTO auth.sessions (id, user_id, created_at, aal) VALUES ('{id}', '{user}', '2025-03-01', 'aal1'); \
         UPDATE auth.sessions SET {set} WHERE id = '{id}';"
    );
    for (n, token) in tokens.iter().enumerate() {
        let parent = n.checked_sub(1).map_or("", |before| tokens[before]);
        let revoked = n + 1 < tokens.len();
        sql.push_str(&format!(
            "INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked, parent) \
             VALUES ('{token}', '{user}', '{id}', {revoked}, '{parent}');"
        ));
    }
    sql
}

/// SQL: `users` more users of the source with `each` sessions each.
fn many_there(users: u32, each: u32) -> String {
    format!(
        "WITH u AS (INSERT INTO auth.users (id, email, email_confirmed_at) \
                    SELECT gen_random_uuid(), 'many' || n || '@example.com', now() FROM generate_series(1, {users}) n \
                    RETURNING id), \
              s AS (INSERT INTO auth.sessions (id, user_id, created_at, aal) \
                    SELECT gen_random_uuid(), u.id, now() - make_interval(mins => n), 'aal1' \
                      FROM u CROSS JOIN generate_series(1, {each}) n RETURNING id, user_id) \
         INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked) \
         SELECT left(md5(id::text), 12), user_id, id, false FROM s;"
    )
}

/// Changes the source, as its superuser.
async fn at_source(source: &Source, sql: &str) {
    let mut db = quiet(&common::router::PgTarget::from_env().url_for(&source.name)).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&mut db).await.unwrap();
    db.close().await.ok();
}

/// Whoever is signed in at the source stays signed in here, with the token that their browser has. What cannot come is
/// named before the cutover, and nothing that is kept of a token or of a key opens a session.
#[tokio::test]
async fn whoever_is_signed_in_at_the_source_stays_signed_in() {
    let w = World::start().await;
    logs().1.store(true, std::sync::atomic::Ordering::Release);
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, grace, linus, _, old, rosa] = source.users;
    let key = [0x5a_u8; 32];
    let written_key = data_encoding::BASE64URL_NOPAD.encode(&key);
    let [phone, laptop, tablet, work, home, signed_out] = [(); 6].map(|()| Uuid::now_v7());
    let other = Uuid::now_v7;
    let used = "refreshed_at = now() AT TIME ZONE 'UTC' - interval '1 day', user_agent = 'Firefox', ip = '203.0.113.9'";
    let ends = "oauth_client_id = '00000000-0000-0000-0000-000000000000', not_after = now() + interval '2 days'";
    let there = [
        session_there(phone, ada, used, &["aaaaaaaa2222", "bbbbbbbb2222"]),
        session_there(
            laptop,
            ada,
            &format!("refresh_token_hmac_key = '{written_key}', refresh_token_counter = 5"),
            &[],
        ),
        session_there(tablet, grace, ends, &["Q0xNWVpfLTAxMjM0NTY3OA"]),
        session_there(work, rosa, "aal = 'aal2'", &["cccccccc2222"]),
        session_there(home, linus, "aal = NULL", &["dddddddd2222"]),
        // Another app's, one with a key that only the source can read, one without the second step of its user, one
        // that is over, one that was signed out, and tokens from before there were sessions.
        session_there(other(), ada, "oauth_client_id = gen_random_uuid()", &["eeeeeeee2222"]),
        session_there(other(), ada, "refresh_token_hmac_key = '{\"key_id\": \"1\"}', refresh_token_counter = 1", &[]),
        session_there(other(), rosa, "aal = 'aal1'", &["ffffffff2222"]),
        session_there(other(), old, "not_after = now() - interval '1 minute'", &["gggggggg2222"]),
        session_there(signed_out, old, "aal = 'aal1'", &["hhhhhhhh2222"]),
        format!(
            "UPDATE auth.refresh_tokens SET revoked = true WHERE session_id = '{signed_out}'; \
             INSERT INTO auth.refresh_tokens (token, user_id, revoked) \
             VALUES ('iiiiiiii2222', '{ada}', false), ('jjjjjjjj2222', '{ada}', true);"
        ),
        many_there(300, 1),
    ];
    at_source(&source, &there.concat()).await;

    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    let left = json!({ "encrypted": 1, "older": 1, "other_apps": 1, "second_step": 1 });
    let comes = json!({ "users": 304, "importable": 305, "left": left, "unread": false });
    assert_eq!(imp["report"]["auth"]["sessions"], comes, "{imp:#}");
    let told = entry(&imp["report"]["verification"]["checks"], "name", "sessions");
    assert_eq!(told["status"], "warning");
    for text in [
        "305 sessions of 304 users come along",
        "1 stay behind: the source encrypted",
        "storageKey: 'sb-<first",
        "For up to 24 hours after the cutover the import looks at the source once a minute",
    ] {
        assert!(told["detail"].as_str().unwrap().contains(text), "{text}: {told}");
    }
    let approval = w.approve_cutover(id).await;
    let approval = app.get(&format!("/v1/approvals/{approval}"), owner).await;
    for text in ["import 306 users with 305 sessions", "keep the sealed connection to the source for up to 24 hours"] {
        assert!(approval.text.contains(text), "{}", approval.text);
    }
    assert_eq!(w.run_cutover().await, 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    let left = json!({ "encrypted": 1, "other_apps": 1, "second_step": 1 });
    let mut came = json!({ "wanted": true, "users": 304, "written": 305, "left": left });
    came["looks"] = w.looks(id).await;
    assert_eq!(imp["report"]["cutover"]["sessions"], came);
    assert!(imp["report"]["cutover"].get("follow_after").is_none(), "{imp:#}");

    let as_there = format!(
        "SELECT count(*) FROM auth_private.sessions \
          WHERE id = '{phone}' AND ip = '203.0.113.9' AND user_agent = 'Firefox' AND auth_time = '2025-03-01' \
            AND last_seen_at BETWEEN now() - interval '25 hours' AND now() - interval '23 hours'"
    );
    let with_its_end = format!(
        "SELECT count(*) FROM auth_private.sessions s JOIN auth_private.refresh_tokens t ON t.session_id = s.id \
          WHERE s.id = '{tablet}' AND s.expires_at = s.not_after AND t.expires_at = s.not_after"
    );
    assert_eq!((w.ws_scalar(&as_there).await, w.ws_scalar(&with_its_end).await), (1, 1));
    let signed = moved::signed(laptop, 5, &key);
    let opened = [
        ("bbbbbbbb2222", ada, phone),
        (signed.as_str(), ada, laptop),
        ("Q0xNWVpfLTAxMjM0NTY3OA", grace, tablet),
        ("cccccccc2222", rosa, work),
        ("dddddddd2222", linus, home),
    ];
    let mut secrets = vec!["aaaaaaaa2222".to_owned(), written_key, data_encoding::HEXLOWER.encode(&key)];
    secrets.extend(opened.iter().map(|(token, ..)| (*token).to_owned()));
    let hash = |token: &String| data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(token.as_bytes()));
    let hashes: Vec<String> = secrets.iter().map(hash).collect();
    secrets.extend(hashes);
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    assert_eq!(w.stack.tables_holding(&secrets).await, Vec::<String>::new());

    for (token, user, session) in opened {
        let body = w.api_refresh(token).await.unwrap();
        let claims = claims(&body);
        let who = (&claims["sub"], &claims["session_id"], &claims["aal"]);
        assert_eq!(who, (&json!(user), &json!(session), &json!("aal1")), "{claims}");
        assert_eq!(claims["amr"], json!([{ "method": "import", "timestamp": 1_740_787_200 }]), "{claims}");
        let access = body["access_token"].as_str().unwrap();
        let (status, me) = w.api_as(access, Method::GET, "/auth/v1/user", &w.client_id, Value::Null).await;
        assert_eq!((status, &me["id"]), (StatusCode::OK, &json!(user)), "{me}");
    }
    for token in ["eeeeeeee2222", "ffffffff2222", "gggggggg2222", "hhhhhhhh2222", "iiiiiiii2222"] {
        assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
    }
    let log = String::from_utf8_lossy(&logs().0.lock().unwrap()).into_owned();
    let logged: Vec<&&str> = secrets.iter().filter(|secret| log.contains(**secret)).collect();
    assert!(logged.is_empty(), "{logged:?}");

    drop_source(&source).await;
    w.cleanup().await;
}

/// The source goes on between two runs of the last step, and the second one brings what its browsers have then. Whoever
/// changed something here in between gets nothing that was open before. A session that is used here stays as it is, its
/// user's others are brought up to date, and whoever signed out here stays signed out.
#[tokio::test]
async fn a_second_run_brings_the_sessions_as_they_are_now() {
    let w = World::start().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, grace, linus, nameless, old, _] = source.users;
    let [phone, laptop] = [(); 2].map(|()| Uuid::now_v7());
    let used = |days: u32| format!("refreshed_at = now() AT TIME ZONE 'UTC' - interval '{days} days'");
    let there = [
        session_there(phone, ada, &used(1), &["aaaaaaaa2222"]),
        session_there(laptop, ada, &used(9), &["bbbbbbbb2222"]),
        session_there(Uuid::now_v7(), grace, &used(7), &["cccccccc2222"]),
        session_there(Uuid::now_v7(), linus, &used(8), &["dddddddd2222"]),
        session_there(Uuid::now_v7(), old, &used(2), &["eeeeeeee2222"]),
        session_there(Uuid::now_v7(), old, &used(3), &["eeeeeeee3333"]),
        session_there(Uuid::now_v7(), old, &used(4), &["eeeeeeee4444"]),
        session_there(Uuid::now_v7(), nameless, &used(5), &["ffffffff2222"]),
        session_there(Uuid::now_v7(), nameless, &used(6), &["ffffffff3333"]),
    ];
    at_source(&source, &there.concat()).await;
    let begin = async |project: Uuid| {
        let r = app.post(&format!("/v1/projects/{project}/imports"), owner, request(&source, false)).await;
        r.assert(StatusCode::CREATED, "");
        let id = r.id_at("/id");
        assert_eq!(w.import_users(id, &source).await["inserted"], 6);
        id
    };
    let id = begin(w.project).await;

    // Before the sessions come linus is banned, and while they are written the app's server gives grace a password.
    let r = app.post_empty(&format!("/v1/environments/{}/auth/secret-key/rotate", w.prod), owner).await;
    let secret = r.body["secret_key"].as_str().unwrap().to_owned();
    let path = format!("/auth/v1/admin/users/{linus}");
    let (status, body) = w.api(Method::PUT, &path, &secret, json!({ "ban_duration": "24h" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let password = format!(
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash, set_by) \
         SELECT project_id, user_id, 'x', 'key' FROM auth.consents WHERE subject = '{grace}'"
    );
    let first = w.stack.meanwhile(&password, w.import_sessions(id, &source, Limits::default())).await;
    assert_eq!((&first["users"], &first["written"]), (&json!(3), &json!(7)), "{first}");

    // There: two browsers get a new token, one signs out, and two are new. Here: old comes with one of theirs, and the
    // nameless one signs out.
    let here = w.api_refresh("eeeeeeee2222").await.unwrap();
    let leaves = w.api_refresh("ffffffff2222").await.unwrap();
    let access = leaves["access_token"].as_str().unwrap();
    let (status, _) = w.api_as(access, Method::POST, "/auth/v1/logout?scope=global", &w.client_id, Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let goes_on = format!(
        "UPDATE auth.refresh_tokens SET revoked = true WHERE token = 'aaaaaaaa2222'; \
         INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked, parent) \
         VALUES ('aaaaaaaa3333', '{ada}', '{phone}', false, 'aaaaaaaa2222'); \
         DELETE FROM auth.sessions WHERE id = '{laptop}'; \
         INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked, parent) \
         SELECT 'eeeeeeee5555', user_id, session_id, false, token \
           FROM auth.refresh_tokens WHERE token = 'eeeeeeee3333'; \
         UPDATE auth.refresh_tokens SET revoked = true WHERE token = 'eeeeeeee3333';"
    );
    let new = [
        session_there(Uuid::now_v7(), old, &used(0), &["gggggggg2222"]),
        session_there(Uuid::now_v7(), nameless, &used(0), &["ffffffff4444"]),
    ];
    at_source(&source, &(goes_on + &new.concat())).await;
    let second = w.import_sessions(id, &source, Limits::default()).await;
    assert_eq!((&second["users"], &second["written"]), (&json!(2), &json!(5)), "{second}");
    assert_eq!(w.ws_scalar("SELECT count(*) FROM auth_private.sessions").await, 5);
    let ours = here["refresh_token"].as_str().unwrap();
    for token in ["aaaaaaaa3333", "eeeeeeee5555", "eeeeeeee4444", "gggggggg2222", ours] {
        assert!(w.api_refresh(token).await.is_ok(), "{token}");
    }
    let refused = ["bbbbbbbb2222", "cccccccc2222", "dddddddd2222", "ffffffff2222", "ffffffff3333", "ffffffff4444"];
    for token in refused {
        assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
    }

    // Into another project of the workspace: a session has an id of its own there. The newest come, as many as may.
    let (blog, _) = app.create_project(owner, ws, "blog").await;
    let id = begin(blog).await;
    let few = w.import_sessions(id, &source, Limits { each: 2, all: 3 }).await;
    assert_eq!(few, json!({ "wanted": true, "users": 3, "written": 3, "left": { "too_many": 7 } }));
    let newest = format!(
        "SELECT count(*) FROM auth_private.sessions \
          WHERE project_id = '{blog}' AND last_seen_at > now() - interval '4 days' AND id <> '{phone}'"
    );
    assert_eq!(w.ws_scalar(&newest).await, 3);
    // More than one answer of the source holds, and more of a user than come.
    at_source(&source, &many_there(30, 201)).await;
    w.import_users(id, &source).await;
    let all = w.import_sessions(id, &source, Limits::default()).await;
    assert_eq!(all, json!({ "wanted": true, "users": 35, "written": 6010, "left": { "too_many": 30 } }));

    // A source that does not show its sessions any more says nothing of those that are here. That is an error where
    // the import could read them before: the approval was for sessions.
    let of_blog = format!("SELECT count(*) FROM auth_private.sessions WHERE project_id = '{blog}'");
    at_source(&source, &format!("REVOKE SELECT ON auth.sessions FROM {}", source.name)).await;
    for (unread, error) in [(false, Some("source_invalid")), (true, None)] {
        let survey = format!("'{{\"auth\": {{\"sessions\": {{\"unread\": {unread}}}}}}}'");
        w.exec(&format!("UPDATE imports SET report = {survey} WHERE id = '{id}'")).await;
        let step = w.sessions_step(id, &source, Limits::default()).await;
        assert_eq!(step.err().map(|err| err.code), error);
        assert_eq!(w.ws_scalar(&of_blog).await, 6010);
    }

    // One that is asked to leave them behind ends what the others brought, but for the session that somebody uses.
    let used = format!(
        "UPDATE auth_private.refresh_tokens SET rotated_at = now() \
          WHERE id = (SELECT t.id FROM auth_private.refresh_tokens t \
                        JOIN auth.consents c ON c.project_id = t.project_id AND c.user_id = t.user_id \
                       WHERE c.project_id = '{blog}' AND c.subject = '{old}' LIMIT 1)"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(used)).execute(&mut w.stack.admin().await).await.unwrap();
    let row = oxarium_backend::repo::imports::get(&app.db, id).await.unwrap().unwrap();
    let none = oxarium_backend::imports::sessions::leave(&app.state, &row, &|| Ok(())).await.unwrap();
    assert_eq!(none, json!({ "wanted": false, "users": 0, "written": 0, "left": {} }));
    assert_eq!(w.ws_scalar(&of_blog).await, 1);
    assert_eq!(w.ws_scalar("SELECT count(*) FROM auth_private.sessions").await, 6);

    drop_source(&source).await;
    w.cleanup().await;
}

/// Whoever has pressed "That was not me" stays signed out, also where only a session of the source has used the
/// account: neither another run of the import nor a look at the source brings a password or a session back. The
/// others' come as ever.
#[tokio::test]
async fn a_second_run_brings_nothing_back_that_a_press_has_ended() {
    let w = World::start().await;
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, _, _, _, old, rosa] = source.users;
    let there = [
        session_there(Uuid::now_v7(), ada, "aal = 'aal1'", &["aaaaaaaa2222"]),
        session_there(Uuid::now_v7(), ada, "aal = 'aal1'", &["bbbbbbbb2222"]),
        session_there(Uuid::now_v7(), old, "aal = 'aal1'", &["ffffffff2222"]),
        session_there(Uuid::now_v7(), rosa, "aal = 'aal2'", &["gggggggg2222"]),
        session_there(Uuid::now_v7(), rosa, "aal = 'aal2'", &["hhhhhhhh2222"]),
    ];
    at_source(&source, &there.concat()).await;
    let imports = format!("/v1/projects/{}/imports", w.project);
    let r = w.stack.app.post(&imports, &w.stack.owner.auth, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let run = async || {
        let users = w.import_users(id, &source).await;
        let sessions = w.import_sessions(id, &source, Limits::default()).await;
        [&users["inserted"], &users["existing"], &sessions["users"], &sessions["written"]].map(|n| n.as_u64().unwrap())
    };
    assert_eq!(run().await, [6, 0, 3, 5]);

    // Somebody comes with a session of each: they take a new password for ada, and give old an authenticator app.
    let comes = async |token: &str| w.api_refresh(token).await.unwrap()["access_token"].as_str().unwrap().to_owned();
    let call = async |access: &str, method: Method, path: &str, body: Value| {
        let (status, body) = w.api_as(access, method, path, &w.client_id, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    };
    let access = comes("aaaaaaaa2222").await;
    call(&access, Method::PUT, "/auth/v1/user", json!({ "password": "one of somebody else" })).await;
    w.not_me("ada@example.com").await;
    let access = comes("ffffffff2222").await;
    let made = call(&access, Method::POST, "/auth/v1/factors", json!({ "factor_type": "totp" })).await;
    let factor = format!("/auth/v1/factors/{}", made["id"].as_str().unwrap());
    let asked = call(&access, Method::POST, &format!("{factor}/challenge"), json!({})).await;
    let secret = totp::decode_secret(made["totp"]["secret"].as_str().unwrap()).unwrap();
    let answer = json!({ "challenge_id": asked["id"], "code": totp::generate(secret, totp::now_unix()).unwrap() });
    call(&access, Method::POST, &format!("{factor}/verify"), answer).await;
    w.not_me("old@example.com").await;

    let nothing_is_back = async |tokens: &[&str]| {
        for (user, email) in [(ada, "ada@example.com"), (old, "old@example.com")] {
            assert_eq!(w.account(user).await["password"], Value::Null, "{email}");
            assert!(w.api_signin(email, OLD_PASSWORD).await.is_err(), "{email}");
        }
        for token in tokens {
            assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
        }
    };
    let theirs = ["aaaaaaaa2222", "bbbbbbbb2222", "ffffffff2222"];
    nothing_is_back(&theirs).await;
    // Three are written anew. Rosa's account stays with her two sessions, which nobody has used yet.
    assert_eq!(run().await, [3, 3, 1, 2]);
    nothing_is_back(&theirs).await;

    // At the source every browser goes on and gets a newer token.
    w.through(id, 0).await;
    let goes_on = "UPDATE auth.refresh_tokens SET revoked = true; \
                   INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked, parent) \
                   SELECT replace(token, '2222', '3333'), user_id, session_id, false, token FROM auth.refresh_tokens";
    at_source(&source, goes_on).await;
    assert_eq!((w.look_for_tokens().await, w.look().await), (1, 1));
    let looked = w.looks(id).await;
    assert_eq!((&looked["renewed"], &looked["ended"]), (&json!(2), &json!(0)), "{looked}");
    nothing_is_back(&["aaaaaaaa3333", "bbbbbbbb3333", "ffffffff3333"]).await;
    for token in ["gggggggg3333", "hhhhhhhh3333"] {
        assert!(w.api_refresh(token).await.is_ok(), "{token}");
    }

    drop_source(&source).await;
    w.cleanup().await;
}

/// A browser that gets a newer token at the source after the cutover stays signed in: the import looks for it there and
/// keeps the connection for that, sealed, until somebody ends it. Whoever was signed out, banned or deleted here since
/// stays that, a session that is used here goes on here only, and no other one is opened.
#[tokio::test]
async fn whoever_goes_on_at_the_source_after_the_cutover_stays_signed_in() {
    let w = World::start().await;
    logs().1.store(true, std::sync::atomic::Ordering::Release);
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, grace, linus, nameless, old, rosa] = source.users;
    let [phone, laptop, banned, deleted, left, upgraded, later, here] = [(); 8].map(|()| Uuid::now_v7());
    let there = [
        session_there(phone, ada, "aal = 'aal1'", &["aaaaaaaa2222"]),
        session_there(laptop, ada, "aal = 'aal1'", &["bbbbbbbb2222"]),
        session_there(banned, grace, "aal = 'aal1'", &["cccccccc2222"]),
        session_there(deleted, linus, "aal = 'aal1'", &["dddddddd2222"]),
        session_there(left, nameless, "aal = 'aal1'", &["eeeeeeee2222"]),
        session_there(upgraded, old, "aal = 'aal1'", &["ffffffff2222"]),
        session_there(later, old, "aal = 'aal1'", &["ffffffff5555"]),
        session_there(here, rosa, "aal = 'aal2'", &["gggggggg2222"]),
    ];
    at_source(&source, &there.concat()).await;
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let erase = format!("/v1/imports/{id}/source");
    app.delete(&erase, owner).await.assert(StatusCode::CONFLICT, "conflict");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    w.approve_cutover(id).await;
    assert_eq!(w.run_cutover().await, 1);
    let begun = w.looks(id).await;
    let whole = json!({
        "source_kept_until": begun["source_kept_until"], "source_erased_at": null, "ended_by": null,
        "silent_since": null, "renewed": 0, "ended": 0,
    });
    assert!(begun["source_kept_until"].is_string() && begun == whole, "{begun}");
    let kept = "SELECT count(*) FROM import_follows f JOIN imports i ON i.id = f.import_id \
                 WHERE i.source_sealed IS NULL AND f.until - now() BETWEEN interval '23 hours' AND interval '24 hours'";
    assert_eq!(w.i64(kept).await, 1);
    // What is kept opens as this import's in this workspace only.
    let (key_id, sealed): (String, Vec<u8>) =
        sqlx::query_as("SELECT source_key_id, source_sealed FROM import_follows").fetch_one(&app.db).await.unwrap();
    let (import_id, workspace_id) = (id, w.stack.owner.workspace_id);
    for (aad, opens) in [
        (Aad::FollowedSource { workspace_id, import_id }, true),
        (Aad::FollowedSource { workspace_id: import_id, import_id }, false),
        (Aad::FollowedSource { workspace_id, import_id: workspace_id }, false),
        (Aad::ImportSource { import_id }, false),
    ] {
        assert_eq!(app.state.keyring.open(&key_id, &sealed, aad).is_ok(), opens);
    }

    // Here: grace is banned, linus deleted, the nameless one comes and signs out, rosa comes.
    let r = app.post_empty(&format!("/v1/environments/{}/auth/secret-key/rotate", w.prod), owner).await;
    let secret = r.body["secret_key"].as_str().unwrap().to_owned();
    let user = |id: Uuid| format!("/auth/v1/admin/users/{id}");
    let (status, body) = w.api(Method::PUT, &user(grace), &secret, json!({ "ban_duration": "24h" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = w.api(Method::DELETE, &user(linus), &secret, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let leaves = w.api_refresh("eeeeeeee2222").await.unwrap();
    let access = leaves["access_token"].as_str().unwrap();
    let (status, _) = w.api_as(access, Method::POST, "/auth/v1/logout?scope=global", &w.client_id, Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rosas = w.api_refresh("gggggggg2222").await.unwrap();

    // There: browsers get newer tokens, one of them signed ones from now on, ada signs out on the laptop, and she and
    // the nameless one sign in anew.
    let key = [0x5a_u8; 32];
    let again = |session: Uuid, before: &str, token: &str| {
        format!(
            "UPDATE auth.refresh_tokens SET revoked = true WHERE token = '{before}'; \
             INSERT INTO auth.refresh_tokens (token, user_id, session_id, revoked, parent) \
             SELECT '{token}', user_id, id, false, '{before}' FROM auth.sessions WHERE id = '{session}';"
        )
    };
    let goes_on = [
        again(phone, "aaaaaaaa2222", "aaaaaaaa3333"),
        format!("DELETE FROM auth.sessions WHERE id = '{laptop}';"),
        session_there(Uuid::now_v7(), ada, "aal = 'aal1'", &["hhhhhhhh2222"]),
        again(banned, "cccccccc2222", "cccccccc3333"),
        again(deleted, "dddddddd2222", "dddddddd3333"),
        session_there(Uuid::now_v7(), nameless, "aal = 'aal1'", &["eeeeeeee3333"]),
        again(upgraded, "ffffffff2222", "ffffffff3333"),
        format!(
            "UPDATE auth.refresh_tokens SET revoked = true WHERE token = 'ffffffff3333'; \
             UPDATE auth.sessions SET refresh_token_hmac_key = '{}', refresh_token_counter = 1 \
              WHERE id = '{upgraded}';",
            data_encoding::BASE64URL_NOPAD.encode(&key)
        ),
        again(here, "gggggggg2222", "gggggggg3333"),
    ];
    at_source(&source, &goes_on.concat()).await;
    assert_eq!(w.look_for_tokens().await, 1);
    assert_eq!(follow::run_due(&app.state).await, 0, "the next one is due in a minute");
    let looked = w.looks(id).await;
    assert_eq!((&looked["renewed"], &looked["ended"]), (&json!(2), &json!(1)), "{looked}");
    let signed = moved::signed(upgraded, 1, &key);
    for token in ["aaaaaaaa3333", signed.as_str(), rosas["refresh_token"].as_str().unwrap()] {
        assert!(w.api_refresh(token).await.is_ok(), "{token}");
    }
    for token in ["bbbbbbbb2222", "cccccccc3333", "dddddddd3333", "eeeeeeee3333", "gggggggg3333", "hhhhhhhh2222"] {
        assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
    }

    // A transaction of the source that ended after a later one was seen: what the last look saw is read once more.
    let late = again(later, "ffffffff5555", "ffffffff6666")
        + "UPDATE auth.refresh_tokens SET id = -5 WHERE token = 'ffffffff6666'";
    at_source(&source, &late).await;
    assert_eq!(w.look_for_tokens().await, 1);

    // Whoever may ask for a cutover may end it, and the connection is gone with that. A look that has begun by then
    // changes nothing any more.
    w.exec("UPDATE import_follows SET due_at = now()").await;
    assert!(follow::due(&app.state, &[workspace_id]).await.is_none(), "one at a time of each workspace");
    let begun = follow::due(&app.state, &[]).await.unwrap();
    let (_, reader) = app.create_token(owner, workspace_id, &["projects:read"], None).await;
    app.delete(&erase, &reader).await.assert(StatusCode::FORBIDDEN, "");
    let beta = app.post("/v1/workspaces", owner, json!({ "name": "Beta" })).await;
    let stranger = app.add_member(owner, beta.id_at("/id"), "stranger@example.com", "owner").await.auth;
    app.delete(&erase, &stranger).await.assert(StatusCode::NOT_FOUND, "not_found");
    for _ in 0..2 {
        app.delete(&erase, owner).await.assert(StatusCode::NO_CONTENT, "");
    }
    assert_eq!(w.i64("SELECT count(*) FROM import_follows").await, 0);
    let ended = w.looks(id).await;
    assert!(ended["source_erased_at"].is_string() && ended["source_kept_until"].is_null(), "{ended}");
    let sums = (&ended["ended_by"], &ended["renewed"], &ended["ended"]);
    assert_eq!(sums, (&json!("admin"), &json!(3), &json!(1)), "{ended}");
    assert_eq!(w.i64("SELECT count(*) FROM audit_events WHERE action = 'migration.source_erased'").await, 1);
    at_source(&source, &again(later, "ffffffff6666", "ffffffff7777")).await;
    follow::look(&app.state, &begun).await;
    at_source(&source, &format!("DELETE FROM auth.sessions WHERE id = '{later}'")).await;
    let nothing_newer = oxarium_backend::repo::imports::Follow { after_id: i64::from(i32::MAX), ..begun };
    follow::look(&app.state, &nothing_newer).await;
    assert_eq!(w.look().await, 0);
    assert_eq!(w.api_refresh("ffffffff7777").await.unwrap_err(), "refresh_token_not_found");
    assert!(w.api_refresh("ffffffff6666").await.is_ok());

    let secrets = ["aaaaaaaa3333", "ffffffff3333", "ffffffff6666", "gggggggg3333", signed.as_str(), SOURCE_PASSWORD];
    let log = String::from_utf8_lossy(&logs().0.lock().unwrap()).into_owned();
    let logged: Vec<&&str> = secrets.iter().filter(|secret| log.contains(**secret)).collect();
    assert!(logged.is_empty(), "{logged:?}");
    assert_eq!(w.stack.tables_holding(&secrets).await, Vec::<String>::new());
    let audited = w.text("SELECT string_agg(to_jsonb(a)::text, ' ') FROM audit_events a").await.unwrap();
    let answer = app.get(&format!("/v1/imports/{id}"), owner).await.text;
    for text in [audited, answer] {
        assert!(text.contains("source_erased"));
        assert!(!text.contains(SOURCE_PASSWORD) && !text.contains(&source.name), "{text}");
    }

    drop_source(&source).await;
    w.cleanup().await;
}

/// Whoever signs out at the source after the cutover, is banned or deleted there gets no newer token, and is signed out
/// here too where nobody came with the session yet: the looks go round all that wait. A source that does not show them
/// any more says nothing of them.
#[tokio::test]
async fn a_sign_out_at_the_source_counts_after_the_cutover_too() {
    let w = World::start().await;
    let (app, owner, ws) = (&w.stack.app, &w.stack.owner.auth, w.stack.owner.workspace_id);
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, grace, linus, nameless, old, _] = source.users;
    let [phone, used, signed] = [(); 3].map(|()| Uuid::now_v7());
    let key = [0x5a_u8; 32];
    let signs = format!(
        "refresh_token_hmac_key = '{}', refresh_token_counter = 3",
        data_encoding::BASE64URL_NOPAD.encode(&key)
    );
    let there = [
        session_there(phone, ada, "aal = 'aal1'", &["aaaaaaaa2222"]),
        session_there(Uuid::now_v7(), ada, "aal = 'aal1'", &["bbbbbbbb2222"]),
        session_there(Uuid::now_v7(), grace, "aal = 'aal1'", &["cccccccc2222"]),
        session_there(Uuid::now_v7(), linus, "aal = 'aal1'", &["dddddddd2222"]),
        session_there(signed, nameless, &signs, &[]),
        session_there(used, old, "aal = 'aal1'", &["ffffffff2222"]),
        many_there(1_000, 1),
    ];
    at_source(&source, &there.concat()).await;
    // A person of the workspace since before the import.
    let (blog, _) = app.create_project(owner, ws, "blog").await;
    w.stack.account(blog, "ada@example.com").await;
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    assert_eq!(w.import_users(id, &source).await["inserted"], 1006);
    assert_eq!(w.import_sessions(id, &source, Limits::default()).await["written"], 1006);
    w.through(id, 1_000_000).await;
    // Ada proves her address and joins her account, and old comes with the session.
    w.api_code("ada@example.com").await;
    assert_eq!(w.account(ada).await["holder_address"], "ada@example.com");
    let ours = w.api_refresh("ffffffff2222").await.unwrap();
    let here = "SELECT count(*) FROM auth_private.sessions WHERE amr = '{import}'";
    assert_eq!(w.ws_scalar(here).await, 1006);

    // Where all is as the source says, a look locks and writes no row.
    let mark = w.ws_scalar("SELECT pg_current_xact_id()::text::bigint").await;
    assert_eq!(w.look().await, 1);
    for table in ["auth.users", "auth.consents", "auth_private.sessions", "auth_private.refresh_tokens"] {
        let since =
            format!("SELECT count(*) FROM {table} WHERE greatest(xmin::text::bigint, xmax::text::bigint) >= {mark}");
        assert_eq!(w.ws_scalar(&since).await, 0, "{table}");
    }

    for table in ["sessions", "refresh_tokens", "users", "mfa_factors"] {
        let role = &source.name;
        for (breaks, repairs) in [
            (format!("REVOKE SELECT ON auth.{table} FROM {role}"), format!("GRANT SELECT ON auth.{table} TO {role}")),
            (format!("ALTER TABLE auth.{table} RENAME TO away"), format!("ALTER TABLE auth.away RENAME TO {table}")),
            (
                format!("ALTER TABLE auth.{table} ENABLE ROW LEVEL SECURITY"),
                format!("ALTER TABLE auth.{table} DISABLE ROW LEVEL SECURITY"),
            ),
        ] {
            at_source(&source, &breaks).await;
            w.exec("UPDATE import_follows SET silent_since = now() - interval '9 minutes'").await;
            assert_eq!(w.look().await, 1);
            let silent = "SELECT count(*) FROM import_follows WHERE silent_since < now() - interval '8 minutes'";
            assert_eq!(w.i64(silent).await, 1, "that is no answer: {breaks}");
            at_source(&source, &repairs).await;
        }
    }
    assert_eq!(w.ws_scalar(here).await, 1006, "nobody is out because nothing was shown");

    // There: ada signs out on the phone, grace is banned, linus deleted, the nameless one's browser got two more
    // tokens, and old signs out.
    let changes = format!(
        "DELETE FROM auth.sessions WHERE id IN ('{phone}', '{used}'); \
         UPDATE auth.users SET banned_until = now() + interval '1 day' WHERE id = '{grace}'; \
         UPDATE auth.users SET deleted_at = now() WHERE id = '{linus}'; \
         UPDATE auth.sessions SET refresh_token_counter = 5 WHERE id = '{signed}'"
    );
    at_source(&source, &changes).await;
    assert_eq!(w.look().await, 1);
    let told = w.looks(id).await;
    let sums = (&told["silent_since"], &told["renewed"], &told["ended"]);
    assert_eq!(sums, (&Value::Null, &json!(1), &json!(3)), "{told}");
    assert_eq!(w.ws_scalar(here).await, 1003);
    // Two newer ones than this were given out: two have the session, and it ends.
    let too_old = moved::signed(signed, 3, &key);
    for token in ["aaaaaaaa2222", "cccccccc2222", "dddddddd2222", too_old.as_str()] {
        assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
    }
    for token in ["bbbbbbbb2222", ours["refresh_token"].as_str().unwrap()] {
        assert!(w.api_refresh(token).await.is_ok(), "{token}");
    }

    // A look goes on where the last one stopped, and the next one begins anew. What another import of the project
    // brought is none of this one's.
    at_source(&source, "DELETE FROM auth.sessions").await;
    let others = "UPDATE auth_private.refresh_tokens SET moved = moved || '{\"import\": \"another\"}' \
                   WHERE id = (SELECT id FROM auth_private.refresh_tokens WHERE moved IS NOT NULL \
                                ORDER BY user_id DESC OFFSET 20 LIMIT 1)";
    sqlx::raw_sql(others).execute(&mut w.stack.admin().await).await.unwrap();
    let stopped = "SELECT user_id::text FROM auth_private.refresh_tokens WHERE moved IS NOT NULL \
                    ORDER BY user_id DESC OFFSET 5 LIMIT 1";
    let stopped = w.stack.text(stopped.to_owned()).await;
    w.exec(&format!("UPDATE import_follows SET round_after = '{stopped}'")).await;
    for left in [997, 3] {
        assert_eq!(w.look().await, 1);
        assert_eq!(w.ws_scalar(here).await, left);
    }

    // The connection does not outlive the project: whatever deletes that takes its imports and their looks along.
    let goes_along = "SELECT count(*) FROM pg_constraint \
                       WHERE contype = 'f' AND confdeltype = 'c' \
                         AND (conrelid, confrelid) IN (('import_follows'::regclass, 'imports'::regclass), \
                                                       ('imports'::regclass, 'projects'::regclass))";
    assert_eq!(w.i64(goes_along).await, 2);

    drop_source(&source).await;
    w.cleanup().await;
}

/// A look touches the sessions that wait for their browser, each for the account that it came to, and nothing else of
/// the project. One whose browser comes in the same moment is left to it.
#[tokio::test]
async fn a_look_touches_no_session_but_those_that_wait() {
    let w = World::start().await;
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let source = seed_source_with(SESSIONS_SQL).await;
    let [ada, grace, _, _, old, _] = source.users;
    let [phone, laptop, work] = [(); 3].map(|()| Uuid::now_v7());
    let there = [
        session_there(phone, ada, "aal = 'aal1'", &["aaaaaaaa2222"]),
        session_there(laptop, ada, "aal = 'aal1'", &["bbbbbbbb2222"]),
        session_there(work, grace, "aal = 'aal1'", &["cccccccc2222"]),
    ];
    at_source(&source, &there.concat()).await;
    let begin = async || {
        let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
        r.assert(StatusCode::CREATED, "");
        r.id_at("/id")
    };
    let first = begin().await;
    assert_eq!(w.import_users(first, &source).await["inserted"], 6);
    assert_eq!(w.import_sessions(first, &source, Limits::default()).await["written"], 3);
    w.through(first, 0).await;
    w.api_code("new@example.com").await;
    let here = "SELECT count(*) FROM auth_private.sessions";
    assert_eq!(w.ws_scalar(here).await, 4);

    // Another import of the same users: their accounts are the first one's, and so are the sessions.
    at_source(&source, &session_there(Uuid::now_v7(), old, "aal = 'aal1'", &["ffffffff2222"])).await;
    let second = begin().await;
    assert_eq!(w.import_users(second, &source).await["existing"], 6);
    let none = json!({ "wanted": true, "users": 0, "written": 0, "left": {} });
    assert_eq!(w.import_sessions(second, &source, Limits::default()).await, none);
    assert_eq!(w.ws_scalar(here).await, 4);

    // Ada signs out there on the phone while somebody comes here with that session. The next look sees that it did not
    // open.
    at_source(&source, &format!("DELETE FROM auth.sessions WHERE id = '{phone}'")).await;
    let mut comes = w.stack.admin().await;
    sqlx::raw_sql("BEGIN; SELECT 1 FROM auth_private.sessions FOR NO KEY UPDATE").execute(&mut comes).await.unwrap();
    assert_eq!(w.look().await, 1);
    assert_eq!(w.ws_scalar(here).await, 4);
    sqlx::raw_sql("ROLLBACK").execute(&mut comes).await.unwrap();
    comes.close().await.ok();
    assert_eq!(w.look().await, 1);
    assert_eq!(w.ws_scalar(here).await, 3);

    // A source that says that grace's session is ada's: it ends here, and ada gets none.
    at_source(&source, &format!("UPDATE auth.sessions SET user_id = '{ada}' WHERE id = '{work}'")).await;
    assert_eq!(w.look().await, 1);
    assert_eq!(w.ws_scalar(here).await, 2);
    for token in ["aaaaaaaa2222", "cccccccc2222", "ffffffff2222"] {
        assert_eq!(w.api_refresh(token).await.unwrap_err(), "refresh_token_not_found", "{token}");
    }
    assert!(w.api_refresh("bbbbbbbb2222").await.is_ok());

    drop_source(&source).await;
    w.cleanup().await;
}

/// The looks at a source end with their day, when no session waits any more, and when it has not answered for ten
/// minutes. An answer begins these anew. A recovery of the server ends them too, and the report says so.
#[tokio::test]
async fn the_looks_at_a_source_end_by_themselves() {
    let w = World::start().await;
    let source = seed_source_with(SESSIONS_SQL).await;
    let only = session_there(Uuid::now_v7(), source.users[0], "aal = 'aal1'", &["aaaaaaaa2222"]);
    at_source(&source, &only).await;
    let (app, owner) = (&w.stack.app, &w.stack.owner.auth);
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.import_users(id, &source).await;
    assert_eq!(w.import_sessions(id, &source, Limits::default()).await["written"], 1);
    // Once more after each end.
    w.through(id, 0).await;
    let keep = "CREATE TABLE kept AS SELECT * FROM import_follows; CREATE TABLE told AS SELECT id, report FROM imports";
    sqlx::raw_sql(keep).execute(&app.owner_db).await.unwrap();
    let anew = "INSERT INTO import_follows SELECT * FROM kept; \
                UPDATE imports i SET report = t.report FROM told t WHERE t.id = i.id";
    let silent = |time: &str| format!("UPDATE import_follows SET silent_since = now() - interval '{time}'");
    let ends = async |by: &str| {
        assert_eq!(w.look().await, 1);
        let told = w.looks(id).await;
        assert!(told["ended_by"] == by && told["source_erased_at"].is_string(), "{by}: {told}");
        assert_eq!(w.look().await, 0);
        sqlx::raw_sql(anew).execute(&app.owner_db).await.unwrap();
    };

    w.exec("UPDATE import_follows SET until = now()").await;
    ends("time").await;

    w.exec(&silent("1 hour")).await;
    assert_eq!(w.look().await, 1);
    let told = w.looks(id).await;
    assert!(told["silent_since"].is_null() && told["source_kept_until"].is_string(), "it answered: {told}");
    w.api_refresh("aaaaaaaa2222").await.unwrap();
    ends("done").await;

    drop_source(&source).await;
    w.exec(&silent("9 minutes")).await;
    assert_eq!(w.look().await, 1);
    let told = w.looks(id).await;
    assert!(told["silent_since"].is_string() && told["source_kept_until"].is_string(), "{told}");
    w.exec(&silent("10 minutes")).await;
    ends("source").await;

    // A backup of the server holds the report and not the connection.
    let now = time::OffsetDateTime::now_utc();
    oxarium_backend::platform_backup::recover::recover(&app.state.config, &app.db, now, None).await.unwrap();
    let told = w.text("SELECT (report #> '{cutover,sessions,looks}')::text FROM imports").await.unwrap();
    let told: Value = serde_json::from_str(&told).unwrap();
    assert!(told["ended_by"] == "recovery" && told["source_erased_at"].is_string(), "{told}");
    assert!(told["source_kept_until"].is_null(), "{told}");
    assert_eq!(w.look().await, 0);

    w.cleanup().await;
}

/// A new production database is `ready` before the routers know its route, and the job tries to
/// open it in between: it tries again, and the cutover completes on the same approval.
#[tokio::test]
async fn a_cutover_waits_for_the_route_of_its_new_database() {
    let w = World::start().await;
    let source = seed_source().await;
    let app = &w.stack.app;
    let owner = &w.stack.owner.auth;
    let r = app.post(&format!("/v1/projects/{}/imports", w.project), owner, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    assert_eq!(w.import(id).await["state"], "ready");

    w.approve_cutover(id).await;
    let state = app.state.clone();
    let job = tokio::spawn(async move { oxarium_backend::imports::run_pending(&state).await });
    // The node reports until the job tries to open its database, as a real one does: the job asks for the
    // database's extensions after it made it, so a single report may be of the spec before them, and the
    // database is ready only with a report of the newest. The router learns the route after that try.
    let started = std::time::Instant::now();
    loop {
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "nobody tried to open the new database");
        if let Some(db_ref) = w.db_ref_of(w.prod).await {
            w.run_node().await;
            if w.stack.router.preambles().iter().any(|p| p["ref"] == db_ref) {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    w.stack.sync_routes().await;
    assert_eq!(job.await.unwrap(), 1);
    let imp = w.import(id).await;
    assert_eq!(imp["state"], "completed", "{imp:#}");
    assert_eq!(imp["error"], Value::Null);
    assert_eq!(imp["report"]["cutover"]["database"]["rows"], 6, "{imp:#}");
    assert_eq!(w.i64("SELECT count(*) FROM approvals WHERE action = 'migration.cutover'").await, 1);

    drop_source(&source).await;
    w.cleanup().await;
}

/// What a policy hides from the source's role does not get lost without a word: its table fails by name, and where
/// nobody can tell who has a second step, no user comes.
#[tokio::test]
async fn rows_that_the_source_hides_are_an_error() {
    let w = World::start().await;
    let source = seed_source_with(
        "CREATE TABLE public.orders (id int PRIMARY KEY, shown boolean NOT NULL); \
         INSERT INTO public.orders VALUES (1, true), (2, false); \
         ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY shown ON public.orders USING (shown); GRANT SELECT ON public.orders TO {owner}; \
         ALTER TABLE auth.mfa_factors ENABLE ROW LEVEL SECURITY;",
    )
    .await;
    let path = format!("/v1/projects/{}/imports", w.project);
    let r = w.stack.app.post(&path, &w.stack.owner.auth, request(&source, false)).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    w.converge().await;
    assert_eq!(w.run().await, 1);
    let imp = w.import(id).await;
    let tables = &imp["report"]["database"]["tables"];
    let orders = entry(tables, "name", "orders");
    assert_eq!((&orders["status"], &orders["rows_written"]), (&json!("failed"), &json!(0)), "{orders}");
    assert!(orders["error"].as_str().unwrap().contains("row-level security policy"), "{orders}");
    assert_eq!(entry(tables, "name", "profiles")["status"], "imported", "its owner sees every row");
    assert_eq!((&imp["state"], &imp["error"]["code"]), (&json!("failed"), &json!("source_invalid")), "{imp:#}");
    assert!(imp["error"]["message"].as_str().unwrap().contains("mfa_factors"), "{}", imp["error"]);

    drop_source(&source).await;
    w.cleanup().await;
}

/// The approvals table allows every action of the contract (openapi
/// `Approval.action`, 0056) and every action the code knows.
#[tokio::test]
async fn approvals_allow_every_contract_action() {
    let app = common::TestApp::spawn().await;
    let (def, valid): (String, bool) = sqlx::query_as(
        "SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conname = 'approvals_action_check'",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert!(valid, "the check is validated");
    let contract = [
        "variable.set",
        "variable.delete",
        "database.create",
        "database.backup",
        "database.restore",
        "database.credentials_rotate",
        "database.extension_add",
        "database.extension_remove",
        "database.session",
        "database.query",
        "database.migration",
        "deployment.release",
        "service.update",
        "service.remove",
        "service.run",
        "service.exec",
        "user.ban",
        "user.unban",
        "billing.connection",
        "billing.product",
        "billing.entitlement",
        "ledger.adjust",
        "migration.cutover",
        "auth.passkeys",
        "data_api.update",
    ];
    let known = oxarium_backend::domain::ApprovalAction::ALL.iter().map(|a| a.as_str());
    for action in contract.into_iter().chain(known) {
        assert!(def.contains(&format!("'{action}'")), "{action} is not allowed: {def}");
    }
}
