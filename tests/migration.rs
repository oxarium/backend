//! Imports from Supabase and Vercel (`contract/migration.md`, MG-02–MG-04):
//! a "Supabase" source database in the test Postgres (an `auth` schema with
//! a bcrypt user, RLS, an extension we do not allow) and a fake Vercel API
//! on 127.0.0.1, imported into a preview, verified, held for approval, then
//! cut over into production. Secrets must not appear in responses, the
//! audit log, webhook bodies or the log output.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use common::router::{pg_database, pg_role};
use common::stack::{HOST, Stack};
use http::{Method, Request, StatusCode};
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;
use uuid::Uuid;

const VERCEL_TOKEN: &str = "vercel_tok.SECRET-0123456789";
const VERCEL_VALUE: &str = "vercel-secret-value-7f3a";
const SOURCE_PASSWORD: &str = "src-pw-Q9x7-unusual";
const OLD_PASSWORD: &str = "old supabase password";
const CALLBACK: &str = "https://app.example.test/auth/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// ------------------------------------------------------------------ log capture

/// The log lines written while `on` (the test's own seeding statements,
/// which hold the source password and the bcrypt hash, are not captured).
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
    users: [Uuid; 5],
    hash: String,
}

fn pg_host_port() -> String {
    common::router::PgTarget::from_env().addr
}

/// A small Supabase-shaped database, owned by a SCRAM login role.
async fn seed_source() -> Source {
    let pg = common::router::PgTarget::from_env();
    let name = format!("oxsrc_{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut admin = PgConnection::connect(&pg.admin_url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET password_encryption = 'scram-sha-256'; CREATE ROLE {name} LOGIN PASSWORD '{SOURCE_PASSWORD}'; \
         DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.ok();
    let users = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
    // Supabase writes `$2a$`; the crate writes `$2b$` (same algorithm).
    let hash = bcrypt::hash(OLD_PASSWORD, 4).unwrap().replacen("$2b$", "$2a$", 1);
    let mut db = PgConnection::connect(&pg.url_for(&name)).await.unwrap();
    let [u1, u2, u3, u4, u5] = users;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"
        CREATE SCHEMA auth; CREATE SCHEMA extensions;
        CREATE EXTENSION pgcrypto SCHEMA extensions;
        CREATE EXTENSION "uuid-ossp" SCHEMA extensions;
        CREATE TABLE auth.users (id uuid PRIMARY KEY, email text, encrypted_password text,
            email_confirmed_at timestamptz, created_at timestamptz DEFAULT now(),
            raw_user_meta_data jsonb DEFAULT '{{}}', banned_until timestamptz, deleted_at timestamptz,
            is_anonymous boolean DEFAULT false);
        CREATE TABLE auth.identities (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid REFERENCES auth.users,
            provider text NOT NULL, identity_data jsonb);
        CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULL::uuid $$;
        INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at, raw_user_meta_data) VALUES
          ('{u1}', 'Ada@Example.com', '{hash}', now(), '{{"full_name": "Ada Lovelace"}}'),
          ('{u2}', 'grace@example.com', '', now(), '{{}}'),
          ('{u3}', 'linus@example.com', NULL, NULL, '{{}}'),
          ('{u4}', NULL, NULL, NULL, '{{}}'),
          ('{u5}', 'old@example.com', '$argon2id$v=19$m=4096,t=3,p=1$c29tZXNhbHQ$aGFzaA', now(), '{{}}');
        INSERT INTO auth.identities (user_id, provider, identity_data) VALUES
          ('{u1}', 'email', '{{"sub": "{u1}"}}'),
          ('{u2}', 'google', '{{"sub": "google-sub-42"}}'),
          ('{u3}', 'github', '{{"sub": "77"}}');

        CREATE TYPE public.mood AS ENUM ('happy', 'sad');
        CREATE TABLE public.profiles (id uuid PRIMARY KEY REFERENCES auth.users (id), name text NOT NULL,
            mood public.mood DEFAULT 'happy', token text DEFAULT encode(extensions.gen_random_bytes(8), 'hex'),
            created_at timestamptz DEFAULT now());
        CREATE TABLE public.notes (id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            profile_id uuid NOT NULL REFERENCES public.profiles (id), body text NOT NULL,
            words int GENERATED ALWAYS AS (array_length(regexp_split_to_array(body, ' '), 1)) STORED, tag text);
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
        "#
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
                json!({ "enabled": true, "slug": "biome", "methods": { "email_code": true, "password": true } }),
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

    /// The node "runs" every database it was given (new ones are created in
    /// the test Postgres, with pgcrypto installed as the agent would from
    /// the spec), then the router learns the routes.
    async fn converge(&self) {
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
                    sqlx::raw_sql("CREATE EXTENSION IF NOT EXISTS pgcrypto").execute(&mut db).await.unwrap();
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
        self.stack.sync_routes().await;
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
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, location, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Password sign-in on the hosted page: the status of the form post.
    async fn password_signin(&self, email: &str, password: &str) -> StatusCode {
        let mut cookies = Vec::new();
        let authorize = format!(
            "/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email&state=s&nonce=n\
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
}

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
    let ossp = entry(&db["extensions"], "name", "uuid-ossp");
    assert_eq!(ossp["status"], "not_allowed");
    assert_eq!(entry(&db["extensions"], "name", "plpgsql")["status"], "builtin");
    assert_eq!(db["rls"]["tables"], json!(["public.profiles"]));
    let policy = entry(&db["rls"]["policies"], "name", "own_profile");
    assert_eq!((policy["table"].as_str(), policy["command"].as_str()), (Some("profiles"), Some("SELECT")));
    assert_eq!(policy["roles"], json!(["authenticated"]));
    assert!(policy["using"].as_str().unwrap().contains("auth.uid()"), "{policy}");
    assert_eq!(entry(&db["roles"], "source", "authenticated")["grants"], 1);
    let skipped = db["skipped"].to_string();
    assert!(skipped.contains("profiles_id_fkey") && skipped.contains("auth"), "{skipped}");
    assert!(skipped.contains("language internal"), "{skipped}");
    assert!(db["failed"].as_array().unwrap().is_empty(), "{:#}", db["failed"]);
    let auth = &report["auth"];
    assert_eq!(auth["users"], 5, "{auth:#}");
    assert_eq!(auth["importable"], 4);
    assert_eq!(auth["with_password"], 1);
    assert_eq!(auth["unsupported_hash"], 1);
    assert_eq!(auth["skipped"], json!({ "no_email": 1 }));
    assert_eq!(auth["unsupported_providers"], json!({ "github": 1 }));
    assert_eq!(auth["providers"]["google"], 1);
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
        assert_eq!(w.ws_scalar(&format!("SELECT count(*) FROM auth.users WHERE id = '{}'", source.users[0])).await, 0);
    };
    untouched(&w).await;
    assert_eq!(w.password_signin("ada@example.com", OLD_PASSWORD).await, StatusCode::UNAUTHORIZED, "no such user yet");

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
    assert_eq!(cut["users"]["inserted"], 4, "{cut:#}");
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
    // Users: the old bcrypt password signs in, then is upgraded to Argon2id.
    assert_eq!(w.ws_scalar(&format!("SELECT count(*) FROM auth.users WHERE id = '{}'", source.users[0])).await, 1);
    assert_eq!(w.ws_scalar("SELECT count(*) FROM auth.users WHERE email = 'linus@example.com'").await, 1);
    assert_eq!(
        w.ws_scalar("SELECT count(*) FROM auth.identities WHERE provider = 'google' AND subject = 'google-sub-42'")
            .await,
        1
    );
    assert_eq!(w.password_signin("ada@example.com", "wrong password").await, StatusCode::UNAUTHORIZED);
    assert_eq!(w.password_signin("ada@example.com", OLD_PASSWORD).await, StatusCode::SEE_OTHER);
    let upgraded = w
        .ws_scalar(&format!(
            "SELECT count(*) FROM auth_private.passwords WHERE user_id = '{}' AND hash LIKE '$argon2id$%'",
            source.users[0]
        ))
        .await;
    assert_eq!(upgraded, 1);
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
