//! Two projects of one workspace, A with a preview, and a person who has an account in both: for the tests of a
//! project's API host and of the hosted sign-in with its issuer.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderMap, Method, Request, StatusCode};
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::common;
use crate::common::stack::{Stack, api_host};

pub const PASSWORD: &str = "a long and unusual pass";
pub const EMAIL: &str = "ana@example.test";
pub const CALLBACK: &str = "https://app.example.test/auth/callback";
/// Registered by hand: `http` on loopback works at every environment.
pub const LOCAL: &str = "http://localhost:3000/auth/callback";

pub struct Site {
    pub stack: Stack,
    /// Publishable keys (refs) of the projects A and B.
    pub a: String,
    pub b: String,
    pub a_id: Uuid,
    pub b_id: Uuid,
    /// The secret keys of A's production and of A's preview `pr-7`.
    pub a_secret: String,
    pub preview_secret: String,
    /// B's production secret key.
    pub b_secret: String,
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    pub text: String,
}

/// A workspace with password and email codes on, projects A and B, a preview `pr-7` of A, and a
/// person with a password and an account in both.
pub async fn site() -> Site {
    site_with(|_| {}).await
}

/// [`site`] with more of the server's settings.
pub async fn site_with(more: impl FnOnce(&mut std::collections::HashMap<String, String>)) -> Site {
    let stack = Stack::start_with(|vars| {
        vars.insert("MAIL_CAPTURE".into(), "on".into());
        more(vars);
    })
    .await;
    let (app, owner, ws) = (&stack.app, &stack.owner, stack.owner.workspace_id);
    let r = app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &owner.auth,
            json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true } }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let mut keys = Vec::new();
    for name in ["Shop", "Blog"] {
        let (project, production) = app.create_project(&owner.auth, ws, name).await;
        let r = app
            .patch(&format!("/v1/projects/{project}/auth"), &owner.auth, json!({ "redirect_uris": [CALLBACK, LOCAL] }))
            .await;
        r.assert(StatusCode::OK, "");
        let key = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
        let r = app.post_empty(&format!("/v1/environments/{production}/auth/secret-key/rotate"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        keys.push((project, key, r.body["secret_key"].as_str().unwrap().to_owned()));
    }
    let r = app.post(&format!("/v1/projects/{}/environments", keys[0].0), &owner.auth, json!({ "name": "pr-7" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let preview = r.id_at("/id");
    let r = app.post_empty(&format!("/v1/environments/{preview}/auth/secret-key/rotate"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let preview_secret = r.body["secret_key"].as_str().unwrap().to_owned();

    let person = stack.user(EMAIL).await;
    stack.join(keys[0].0, &[person]).await;
    stack.join(keys[1].0, &[person]).await;
    let hash = stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
        .bind(person)
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();
    let (b, a) = (keys.pop().unwrap(), keys.pop().unwrap());
    Site { stack, a: a.1, b: b.1, a_id: a.0, b_id: b.0, a_secret: a.2, preview_secret, b_secret: b.2 }
}

/// [`site`] whose workspace signs people in with GitHub too, which is a stand-in.
pub async fn github_site() -> (Site, common::github::GitHub) {
    let github = common::github::GitHub::start().await;
    let (origin, host) = (github.base.clone(), github.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_PROVIDER_ORIGIN".into(), origin);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner, site.stack.owner.workspace_id);
    let body = json!({ "enabled": true, "slug": "kopi", "methods": { "password": true, "email_code": true },
                       "providers": [{ "key": "github", "enabled": true, "client_id": "gh-client",
                                       "client_secret": "gh-secret" }] });
    app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    (site, github)
}

impl Site {
    /// One request to the auth runtime as `host`, from a fixed address unless `peer` says another.
    pub async fn call(
        &self,
        host: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> Answer {
        self.call_from("203.0.113.7:40000", host, method, path, headers, body.map(|b| b.to_string())).await
    }

    pub async fn call_from(
        &self,
        peer: &str,
        host: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> Answer {
        let mut req = Request::builder().method(method).uri(path).header("host", host);
        // As supabase-js, unless the test names a version (or `none`): errors as `{code, message}`.
        let version = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("x-supabase-api-version"));
        if version.is_none() {
            req = req.header("x-supabase-api-version", "2024-01-01");
        }
        for (name, value) in headers.iter().filter(|(_, value)| *value != "none") {
            req = req.header(*name, *value);
        }
        let body = match body {
            Some(text) => {
                if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
                    req = req.header("content-type", "application/json");
                }
                Body::from(text)
            }
            None => Body::empty(),
        };
        let mut req = req.body(body).unwrap();
        req.extensions_mut().insert(PeerAddr(peer.parse::<SocketAddr>().unwrap()));
        let response =
            oxarium_backend::enduser::runtime::router(self.stack.app.state.clone()).oneshot(req).await.unwrap();
        let status = response.status();
        let mut headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let status = common::follow_app_refresh(status, &mut headers, &text);
        Answer { status, headers, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), text }
    }

    /// A password sign-in at `host` + `prefix` with the publishable key `key`.
    pub async fn sign_in(&self, key: &str, prefix: &str) -> Answer {
        let path = format!("{prefix}/auth/v1/token?grant_type=password");
        self.call(
            &api_host(key),
            Method::POST,
            &path,
            &[("apikey", key)],
            Some(json!({ "email": EMAIL, "password": PASSWORD })),
        )
        .await
    }

    pub async fn get_user(&self, key: &str, prefix: &str, access: &str) -> Answer {
        let bearer = format!("Bearer {access}");
        let path = format!("{prefix}/auth/v1/user");
        self.call(&api_host(key), Method::GET, &path, &[("apikey", key), ("authorization", bearer.as_str())], None)
            .await
    }

    pub async fn refresh(&self, key: &str, prefix: &str, token: &str) -> Answer {
        let path = format!("{prefix}/auth/v1/token?grant_type=refresh_token");
        self.call(&api_host(key), Method::POST, &path, &[("apikey", key)], Some(json!({ "refresh_token": token })))
            .await
    }

    /// The code and the link of the newest mail to `to` that has them: a notice after it (a changed password)
    /// is passed over.
    pub fn mail(&self, to: &str) -> (String, String) {
        let (code, text) = self.coded(to);
        let link = text.split_whitespace().find(|w| w.starts_with("https://") && w.contains("token="));
        (code, link.expect("a link").to_owned())
    }

    /// The code of the newest mail to `to` that has one.
    pub fn mailed_code(&self, to: &str) -> String {
        self.coded(to).0
    }

    fn coded(&self, to: &str) -> (String, String) {
        let mails = self.stack.app.state.mailer.captured().into_iter().rev().filter(|mail| mail.to == to);
        let mut coded = mails.filter_map(|mail| Some((code_of(&mail.text)?.to_owned(), mail.text)));
        coded.next().expect("a mail with a code")
    }
}

impl Site {
    /// The tables of the Workspace DB and of the control database whose rows hold one of `needles` as text.
    pub async fn tables_holding(&self, needles: &[&str]) -> Vec<String> {
        let needles: Vec<String> = needles.iter().map(|needle| format!("%{needle}%")).collect();
        let mut found = Vec::new();
        let mut admin = self.stack.admin().await;
        let mut owner = self.stack.app.owner_db.acquire().await.unwrap();
        for (db, conn) in [("workspace", &mut admin), ("control", &mut *owner)] {
            let tables: Vec<(String, String)> = sqlx::query_as(
                "SELECT table_schema, table_name FROM information_schema.tables \
                  WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')",
            )
            .fetch_all(&mut *conn)
            .await
            .unwrap();
            for (schema, table) in tables {
                let sql = format!("SELECT count(*) FROM \"{schema}\".\"{table}\" x WHERE x::text LIKE ANY ($1)");
                let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                    .bind(&needles)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap_or_else(|e| panic!("{db} {schema}.{table}: {e}"));
                if n > 0 {
                    found.push(format!("{db} {schema}.{table}"));
                }
            }
        }
        found
    }
}

/// Every log line of this test binary from the first call on, at TRACE level.
pub fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    #[derive(Clone)]
    struct Writer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Writer {
        type Writer = Writer;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Writer(buffer.clone()))
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        buffer
    })
    .clone()
}

/// The six-digit code of a mail's text, if it has one.
pub fn code_of(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()))
}

pub fn claims_of(token: &str) -> Value {
    serde_json::from_slice(&BASE64URL_NOPAD.decode(token.split('.').nth(1).unwrap().as_bytes()).unwrap()).unwrap()
}

/// The issuer of a project's API host in the test stack.
pub fn issuer(key: &str, prefix: &str) -> String {
    format!("https://{}{prefix}/auth/v1", api_host(key))
}
